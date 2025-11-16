"""Classic DH helpers + Trunc16(SHA256(Ks)) derivation."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import dh
import hashlib


# Standard DH parameters (RFC 5114, 2048-bit MODP Group)
# Using smaller parameters for efficiency in assignment context
def generate_dh_params():
    """
    Generate Diffie-Hellman parameters (p, g).
    
    Returns:
        DHParameters object
    """
    # Using 2048-bit MODP group (standard for security)
    # For assignment, we'll use a reasonable size
    parameters = dh.generate_parameters(
        generator=2,
        key_size=2048,
        backend=default_backend()
    )
    return parameters


def generate_dh_keypair(parameters: dh.DHParameters):
    """
    Generate a DH key pair (private key, public key).
    
    Args:
        parameters: DH parameters (p, g)
        
    Returns:
        (private_key, public_key) tuple
    """
    private_key = parameters.generate_private_key()
    public_key = private_key.public_key()
    return private_key, public_key


def compute_shared_secret(private_key: dh.DHPrivateKey, peer_public_key: dh.DHPublicKey) -> bytes:
    """
    Compute shared secret from private key and peer's public key.
    
    Args:
        private_key: Our DH private key
        peer_public_key: Peer's DH public key
        
    Returns:
        Shared secret as bytes
    """
    shared_secret = private_key.exchange(peer_public_key)
    return shared_secret


def derive_session_key(shared_secret: bytes) -> bytes:
    """
    Derive 16-byte AES session key from shared secret.
    Uses Trunc16(SHA256(Ks)) where Ks is the shared secret.
    
    Args:
        shared_secret: DH shared secret bytes
        
    Returns:
        16-byte AES key
    """
    # Compute SHA256 of shared secret
    hash_value = hashlib.sha256(shared_secret).digest()
    
    # Truncate to 16 bytes for AES-128
    session_key = hash_value[:16]
    
    return session_key
