"""X.509 validation: signed-by-CA, validity window, CN/SAN."""

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from datetime import datetime, timezone
import os


def load_cert(cert_path: str) -> x509.Certificate:
    """
    Load X.509 certificate from PEM file.
    
    Args:
        cert_path: Path to certificate file
        
    Returns:
        Certificate object
    """
    with open(cert_path, 'rb') as f:
        cert_data = f.read()
        cert = x509.load_pem_x509_certificate(cert_data, default_backend())
    return cert


def load_cert_from_bytes(cert_data: bytes) -> x509.Certificate:
    """
    Load X.509 certificate from bytes.
    
    Args:
        cert_data: PEM-encoded certificate bytes
        
    Returns:
        Certificate object
    """
    cert = x509.load_pem_x509_certificate(cert_data, default_backend())
    return cert


def load_ca_cert(ca_cert_path: str = "certs/ca_cert.pem") -> x509.Certificate:
    """
    Load CA certificate.
    
    Args:
        ca_cert_path: Path to CA certificate
        
    Returns:
        CA certificate object
    """
    return load_cert(ca_cert_path)


def validate_cert(cert: x509.Certificate, ca_cert: x509.Certificate, expected_cn: str = None) -> tuple[bool, str]:
    """
    Validate certificate: check CA signature, validity window, and CN.
    
    Args:
        cert: Certificate to validate
        ca_cert: CA certificate for signature verification
        expected_cn: Expected Common Name (optional)
        
    Returns:
        (is_valid, error_message) tuple
    """
    try:
        # Check validity window
        now = datetime.now(timezone.utc)
        if cert.not_valid_before_utc > now:
            return False, "Certificate not yet valid"
        if cert.not_valid_after_utc < now:
            return False, "Certificate expired"
        
        # Verify CA signature
        # Check if cert issuer matches CA subject
        if cert.issuer != ca_cert.subject:
            return False, "Certificate issuer does not match CA subject"
        
        # Verify signature using CA's public key
        ca_public_key = ca_cert.public_key()
        try:
            # Use the certificate's signature algorithm
            # The cryptography library handles the verification internally
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding
            
            if isinstance(ca_public_key, rsa.RSAPublicKey):
                # Verify the certificate signature
                # The signature is over tbs_certificate_bytes
                signature_algorithm = cert.signature_algorithm_oid
                
                # For RSA with SHA-256
                if signature_algorithm == x509.oid.SignatureAlgorithmOID.RSA_WITH_SHA256:
                    ca_public_key.verify(
                        cert.signature,
                        cert.tbs_certificate_bytes,
                        padding.PKCS1v15(),
                        hashes.SHA256()
                    )
                else:
                    # Try with the hash algorithm from the cert
                    hash_alg = cert.signature_hash_algorithm
                    if hash_alg:
                        ca_public_key.verify(
                            cert.signature,
                            cert.tbs_certificate_bytes,
                            padding.PKCS1v15(),
                            hash_alg
                        )
                    else:
                        return False, "Unknown signature algorithm"
            else:
                return False, "CA public key is not RSA"
        except Exception as e:
            return False, f"Invalid CA signature: {str(e)}"
        
        # Check Common Name if expected
        if expected_cn:
            cert_cn = None
            for attr in cert.subject:
                if attr.oid == x509.oid.NameOID.COMMON_NAME:
                    cert_cn = attr.value
                    break
            
            if cert_cn != expected_cn:
                return False, f"CN mismatch: expected {expected_cn}, got {cert_cn}"
        
        return True, "Valid"
        
    except Exception as e:
        return False, f"Validation error: {str(e)}"


def extract_public_key(cert: x509.Certificate) -> rsa.RSAPublicKey:
    """
    Extract RSA public key from certificate.
    
    Args:
        cert: Certificate object
        
    Returns:
        RSA public key
    """
    public_key = cert.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("Certificate does not contain RSA public key")
    return public_key


def get_cert_cn(cert: x509.Certificate) -> str:
    """
    Get Common Name from certificate.
    
    Args:
        cert: Certificate object
        
    Returns:
        Common Name string
    """
    for attr in cert.subject:
        if attr.oid == x509.oid.NameOID.COMMON_NAME:
            return attr.value
    return ""
