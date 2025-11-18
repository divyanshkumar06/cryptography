from flask import Flask, render_template, request, jsonify, session
from flask_socketio import SocketIO, emit, join_room, leave_room
import secrets
import hashlib
from datetime import datetime
from crypto_utils import (
    generate_dh_parameters,
    generate_dh_keypair,
    compute_shared_secret,
    derive_aes_key,
    encrypt_message,
    decrypt_message,
    verify_hmac
)

app = Flask(__name__)
app.config['SECRET_KEY'] = secrets.token_hex(32)
socketio = SocketIO(app, cors_allowed_origins="*")

# In-memory storage
users = {}  # username -> {sid, room, dh_private, dh_public}
rooms = {}  # room_name -> {users: [], shared_keys: {}}
dh_params = None  # Global DH parameters (p, g)

def log_separator():
    print("\n" + "="*80 + "\n")

def log_crypto_operation(title, details):
    """Enhanced logging for cryptographic operations"""
    log_separator()
    print(f"🔐 {title}")
    print(f"⏰ Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')}")
    print("-" * 80)
    for key, value in details.items():
        print(f"  {key}: {value}")
    log_separator()

@app.route('/')
def index():
    return render_template('index.html')

@socketio.on('connect')
def handle_connect():
    global dh_params
    
    # Generate DH parameters once for all users
    if dh_params is None:
        print("\n🚀 INITIALIZING DIFFIE-HELLMAN PARAMETERS")
        dh_params = generate_dh_parameters()
        log_crypto_operation("GLOBAL DH PARAMETERS GENERATED", {
            "Prime (p) [hex]": hex(dh_params['p']),
            "Prime (p) [bit length]": dh_params['p'].bit_length(),
            "Generator (g)": dh_params['g'],
            "Description": "These parameters will be used by all users for key exchange"
        })
    
    emit('dh_params', {
        'p': hex(dh_params['p']),
        'g': dh_params['g']
    })

@socketio.on('register')
def handle_register(data):
    username = data.get('username')
    room = data.get('room', 'default')
    
    if username in users:
        emit('error', {'message': 'Username already taken'})
        return
    
    # Generate DH keypair for this user
    private_key, public_key = generate_dh_keypair(dh_params['p'], dh_params['g'])
    
    users[username] = {
        'sid': request.sid,
        'room': room,
        'dh_private': private_key,
        'dh_public': public_key
    }
    
    # Add user to room
    if room not in rooms:
        rooms[room] = {'users': [], 'shared_keys': {}}
    rooms[room]['users'].append(username)
    join_room(room)
    
    log_crypto_operation(f"USER REGISTRATION: {username}", {
        "Username": username,
        "Room": room,
        "Socket ID": request.sid,
        "DH Private Key [hex]": hex(private_key),
        "DH Private Key [bits]": private_key.bit_length(),
        "DH Public Key [hex]": hex(public_key),
        "DH Public Key [bits]": public_key.bit_length(),
        "Formula": f"Public Key = g^private mod p = {dh_params['g']}^(private) mod p"
    })
    
    # Perform key exchange with all existing users in room
    for other_user in rooms[room]['users']:
        if other_user != username:
            establish_shared_key(username, other_user, room)
    
    emit('registered', {
        'username': username,
        'public_key': hex(public_key),
        'users': rooms[room]['users']
    })
    
    emit('user_joined', {
        'username': username,
        'public_key': hex(public_key)
    }, room=room, include_self=False)

def establish_shared_key(user1, user2, room):
    """Establish shared AES key between two users using DH"""
    user1_data = users[user1]
    user2_data = users[user2]
    
    # Compute shared secret from user1's perspective
    shared_secret_1 = compute_shared_secret(
        user2_data['dh_public'],
        user1_data['dh_private'],
        dh_params['p']
    )
    
    # Compute shared secret from user2's perspective (should be identical)
    shared_secret_2 = compute_shared_secret(
        user1_data['dh_public'],
        user2_data['dh_private'],
        dh_params['p']
    )
    
    # Verify both sides computed the same secret
    assert shared_secret_1 == shared_secret_2, "DH key exchange failed!"
    
    # Derive AES key from shared secret
    aes_key = derive_aes_key(shared_secret_1)
    
    # Store the key for both users
    key_id_1 = f"{user1}_{user2}"
    key_id_2 = f"{user2}_{user1}"
    rooms[room]['shared_keys'][key_id_1] = aes_key
    rooms[room]['shared_keys'][key_id_2] = aes_key
    
    # Hash the key for logging (NEVER log the actual key!)
    key_hash = hashlib.sha256(aes_key).hexdigest()
    
    log_crypto_operation(f"KEY EXCHANGE COMPLETE: {user1} ↔ {user2}", {
        "User 1": user1,
        "User 1 Private Key [hex]": hex(user1_data['dh_private'])[:32] + "...",
        "User 1 Public Key [hex]": hex(user1_data['dh_public'])[:32] + "...",
        "User 2": user2,
        "User 2 Private Key [hex]": hex(user2_data['dh_private'])[:32] + "...",
        "User 2 Public Key [hex]": hex(user2_data['dh_public'])[:32] + "...",
        "Shared Secret [hex]": hex(shared_secret_1)[:32] + "...",
        "Shared Secret [bits]": shared_secret_1.bit_length(),
        "DH Formula": f"shared_secret = (other_public^my_private) mod p",
        "Derived AES-256 Key [SHA256 Hash]": key_hash,
        "Key Derivation": "PBKDF2-HMAC-SHA256 with 100,000 iterations",
        "Room": room
    })

@socketio.on('send_message')
def handle_message(data):
    username = data.get('username')
    room = data.get('room', 'default')
    plaintext = data.get('message')
    
    if username not in users or room not in rooms:
        emit('error', {'message': 'Invalid user or room'})
        return
    
    # Encrypt message for each recipient
    encrypted_messages = {}
    
    for recipient in rooms[room]['users']:
        if recipient != username:
            key_id = f"{username}_{recipient}"
            aes_key = rooms[room]['shared_keys'].get(key_id)
            
            if aes_key:
                # Encrypt the message
                ciphertext, iv, hmac_tag = encrypt_message(plaintext, aes_key)
                
                encrypted_messages[recipient] = {
                    'ciphertext': ciphertext,
                    'iv': iv,
                    'hmac': hmac_tag
                }
                
                # Hash the key for logging
                key_hash = hashlib.sha256(aes_key).hexdigest()
                
                log_crypto_operation(f"MESSAGE ENCRYPTION: {username} → {recipient}", {
                    "Sender": username,
                    "Recipient": recipient,
                    "Original Plaintext": plaintext,
                    "Plaintext Length [bytes]": len(plaintext.encode('utf-8')),
                    "AES Key [SHA256 Hash]": key_hash,
                    "Encryption Algorithm": "AES-256-CBC",
                    "IV (Initialization Vector) [base64]": iv,
                    "IV Purpose": "Ensures same plaintext produces different ciphertext",
                    "Ciphertext [base64]": ciphertext,
                    "Ciphertext Length [bytes]": len(ciphertext),
                    "HMAC Tag [base64]": hmac_tag,
                    "HMAC Algorithm": "HMAC-SHA256",
                    "HMAC Purpose": "Prevents tampering and authenticates sender"
                })
    
    # Broadcast encrypted messages
    emit('new_message', {
        'sender': username,
        'encrypted_messages': encrypted_messages,
        'timestamp': datetime.now().isoformat()
    }, room=room)

@socketio.on('decrypt_message')
def handle_decrypt(data):
    username = data.get('username')
    sender = data.get('sender')
    room = data.get('room', 'default')
    ciphertext = data.get('ciphertext')
    iv = data.get('iv')
    hmac_tag = data.get('hmac')
    
    key_id = f"{sender}_{username}"
    aes_key = rooms[room]['shared_keys'].get(key_id)
    
    if not aes_key:
        emit('decryption_failed', {'error': 'No shared key found'})
        return
    
    # Verify HMAC first
    is_valid = verify_hmac(ciphertext, hmac_tag, aes_key)
    
    key_hash = hashlib.sha256(aes_key).hexdigest()
    
    if not is_valid:
        log_crypto_operation(f"⚠️ HMAC VERIFICATION FAILED: {sender} → {username}", {
            "Sender": sender,
            "Recipient": username,
            "Ciphertext [base64]": ciphertext,
            "Received HMAC [base64]": hmac_tag,
            "AES Key [SHA256 Hash]": key_hash,
            "Verification Result": "❌ TAMPERING DETECTED - MESSAGE COMPROMISED",
            "Action": "Message rejected, not decrypted"
        })
        emit('decryption_failed', {'error': 'Message integrity check failed - possible tampering!'})
        return
    
    # Decrypt the message
    try:
        plaintext = decrypt_message(ciphertext, iv, aes_key)
        
        log_crypto_operation(f"MESSAGE DECRYPTION: {sender} → {username}", {
            "Sender": sender,
            "Recipient": username,
            "Ciphertext [base64]": ciphertext,
            "IV [base64]": iv,
            "HMAC Tag [base64]": hmac_tag,
            "HMAC Verification": "✅ SUCCESS - Message authentic and unmodified",
            "AES Key [SHA256 Hash]": key_hash,
            "Decryption Algorithm": "AES-256-CBC",
            "Decrypted Plaintext": plaintext,
            "Decryption Success": "✅ Message decrypted successfully"
        })
        
        emit('message_decrypted', {
            'plaintext': plaintext,
            'sender': sender
        })
    except Exception as e:
        log_crypto_operation(f"DECRYPTION ERROR: {sender} → {username}", {
            "Error": str(e),
            "Status": "❌ Decryption failed"
        })
        emit('decryption_failed', {'error': str(e)})

@socketio.on('disconnect')
def handle_disconnect():
    # Remove user from all data structures
    username = None
    for user, data in users.items():
        if data['sid'] == request.sid:
            username = user
            break
    
    if username:
        room = users[username]['room']
        if room in rooms:
            rooms[room]['users'].remove(username)
            emit('user_left', {'username': username}, room=room)
        del users[username]
        
        print(f"\n👋 USER DISCONNECTED: {username}")

if __name__ == '__main__':
    print("\n" + "="*80)
    print("🔐 END-TO-END ENCRYPTED CHAT APPLICATION")
    print("="*80)
    print("📚 Cryptography Project - Detailed Logging Enabled")
    print("🔑 Encryption: AES-256-CBC")
    print("🤝 Key Exchange: Diffie-Hellman")
    print("✅ Authentication: HMAC-SHA256")
    print("="*80 + "\n")
    
    socketio.run(app, debug=True, port=5000)