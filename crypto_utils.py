"""
Cryptography Utilities Module
Implements End-to-End Encryption using:
- Diffie-Hellman Key Exchange
- AES-256-CBC Encryption
- HMAC-SHA256 Authentication
"""

import secrets
import hashlib
import hmac
import base64
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

# ============================================================================
# DIFFIE-HELLMAN KEY EXCHANGE
# ============================================================================

def generate_dh_parameters():
    """
    Generate Diffie-Hellman parameters (prime p and generator g)
    Using a 2048-bit safe prime for strong security
    
    In production, use standardized DH parameters (RFC 3526)
    For this demo, we use a well-known 2048-bit prime
    """
    # RFC 3526 - 2048-bit MODP Group
    # This is a standardized, secure prime number
    p = int(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
        "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
        "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
        "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
        "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
        "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16
    )
    g = 2  # Generator (standard for DH)
    
    return {
        'p': p,
        'g': g
    }

def generate_dh_keypair(p, g):
    """
    Generate a Diffie-Hellman key pair
    
    Args:
        p: Prime modulus
        g: Generator
    
    Returns:
        (private_key, public_key)
        private_key: Random secret integer
        public_key: g^private_key mod p
    """
    # Generate random private key (2048 bits for strong security)
    private_key = secrets.randbits(2048)
    
    # Calculate public key: g^private_key mod p
    public_key = pow(g, private_key, p)
    
    return private_key, public_key

def compute_shared_secret(other_public_key, my_private_key, p):
    """
    Compute the shared secret using the other party's public key
    
    Args:
        other_public_key: The other user's public key
        my_private_key: Your private key
        p: Prime modulus
    
    Returns:
        shared_secret: The shared secret (both parties compute the same value)
        
    Mathematical basis:
        Alice computes: (Bob_public^Alice_private) mod p
        Bob computes: (Alice_public^Bob_private) mod p
        Both get the same result due to: (g^a)^b = (g^b)^a mod p
    """
    shared_secret = pow(other_public_key, my_private_key, p)
    return shared_secret

def derive_aes_key(shared_secret):
    """
    Derive a 256-bit AES key from the DH shared secret
    Uses PBKDF2-HMAC-SHA256 for key derivation
    
    Args:
        shared_secret: The DH shared secret (large integer)
    
    Returns:
        32-byte AES key
    """
    # Convert shared secret to bytes
    secret_bytes = shared_secret.to_bytes(
        (shared_secret.bit_length() + 7) // 8, 
        byteorder='big'
    )
    
    # Use PBKDF2 to derive a strong AES key
    # Salt is derived from the secret itself for deterministic generation
    salt = hashlib.sha256(secret_bytes).digest()
    
    aes_key = hashlib.pbkdf2_hmac(
        'sha256',
        secret_bytes,
        salt,
        100000,  # 100,000 iterations
        dklen=32  # 256 bits
    )
    
    return aes_key

# ============================================================================
# AES-256-CBC ENCRYPTION & DECRYPTION
# ============================================================================

def encrypt_message(plaintext, aes_key):
    """
    Encrypt a message using AES-256 in CBC mode
    
    Args:
        plaintext: The message to encrypt (string)
        aes_key: 32-byte AES key
    
    Returns:
        (ciphertext_b64, iv_b64, hmac_b64)
        All values are base64-encoded for transmission
    """
    # Generate random IV (16 bytes for AES)
    iv = get_random_bytes(16)
    
    # Create AES cipher in CBC mode
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    
    # Pad plaintext to multiple of 16 bytes (AES block size)
    plaintext_bytes = plaintext.encode('utf-8')
    padded_plaintext = pad(plaintext_bytes, AES.block_size)
    
    # Encrypt
    ciphertext = cipher.encrypt(padded_plaintext)
    
    # Generate HMAC for authentication
    hmac_tag = generate_hmac(ciphertext, aes_key)
    
    # Encode to base64 for transmission
    ciphertext_b64 = base64.b64encode(ciphertext).decode('utf-8')
    iv_b64 = base64.b64encode(iv).decode('utf-8')
    hmac_b64 = base64.b64encode(hmac_tag).decode('utf-8')
    
    return ciphertext_b64, iv_b64, hmac_b64

def decrypt_message(ciphertext_b64, iv_b64, aes_key):
    """
    Decrypt a message using AES-256 in CBC mode
    
    Args:
        ciphertext_b64: Base64-encoded ciphertext
        iv_b64: Base64-encoded IV
        aes_key: 32-byte AES key
    
    Returns:
        Decrypted plaintext (string)
    """
    # Decode from base64
    ciphertext = base64.b64decode(ciphertext_b64)
    iv = base64.b64decode(iv_b64)
    
    # Create AES cipher in CBC mode
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    
    # Decrypt
    padded_plaintext = cipher.decrypt(ciphertext)
    
    # Remove padding
    plaintext_bytes = unpad(padded_plaintext, AES.block_size)
    plaintext = plaintext_bytes.decode('utf-8')
    
    return plaintext

# ============================================================================
# HMAC AUTHENTICATION
# ============================================================================

def generate_hmac(ciphertext, aes_key):
    """
    Generate HMAC-SHA256 tag for message authentication
    
    Args:
        ciphertext: The encrypted message (bytes)
        aes_key: The AES key (also used as HMAC key)
    
    Returns:
        32-byte HMAC tag
    """
    h = hmac.new(aes_key, ciphertext, hashlib.sha256)
    return h.digest()

def verify_hmac(ciphertext_b64, hmac_b64, aes_key):
    """
    Verify HMAC tag to ensure message integrity
    
    Args:
        ciphertext_b64: Base64-encoded ciphertext
        hmac_b64: Base64-encoded HMAC tag
        aes_key: The AES key
    
    Returns:
        True if HMAC is valid, False otherwise
    """
    # Decode from base64
    ciphertext = base64.b64decode(ciphertext_b64)
    received_hmac = base64.b64decode(hmac_b64)
    
    # Compute HMAC of the ciphertext
    computed_hmac = generate_hmac(ciphertext, aes_key)
    
    # Use constant-time comparison to prevent timing attacks
    return hmac.compare_digest(computed_hmac, received_hmac)