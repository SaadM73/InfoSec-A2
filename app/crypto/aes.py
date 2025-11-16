"""AES-128(ECB)+PKCS#7 helpers (use library)."""

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
import os


def encrypt(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypt plaintext using AES-128-ECB with PKCS#7 padding.
    
    Args:
        plaintext: Plaintext bytes to encrypt
        key: 16-byte AES key
        
    Returns:
        Encrypted ciphertext bytes
    """
    if len(key) != 16:
        raise ValueError("AES key must be exactly 16 bytes")
    
    # PKCS#7 padding
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext) + padder.finalize()
    
    # AES-128-ECB encryption
    cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    
    return ciphertext


def decrypt(ciphertext: bytes, key: bytes) -> bytes:
    """
    Decrypt ciphertext using AES-128-ECB with PKCS#7 unpadding.
    
    Args:
        ciphertext: Encrypted ciphertext bytes
        key: 16-byte AES key
        
    Returns:
        Decrypted plaintext bytes
    """
    if len(key) != 16:
        raise ValueError("AES key must be exactly 16 bytes")
    
    # AES-128-ECB decryption
    cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()
    
    # PKCS#7 unpadding
    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_data) + unpadder.finalize()
    
    return plaintext
