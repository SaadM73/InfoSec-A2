#!/usr/bin/env python3
"""
Certificate Generation Script
Issues RSA X.509 certificates for client and server, signed by the root CA.
"""

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
import datetime
import sys
import os
import ipaddress

def load_ca():
    """Load CA private key and certificate"""
    with open("certs/ca_private_key.pem", "rb") as f:
        ca_key = serialization.load_pem_private_key(
            f.read(),
            password=None,
            backend=default_backend()
        )
    
    with open("certs/ca_cert.pem", "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read(), default_backend())
    
    return ca_key, ca_cert

def generate_certificate(entity_type, common_name, out_prefix=None):
    """
    Generate a certificate for client or server
    
    Args:
        entity_type: 'server' or 'client'
        common_name: CN for the certificate (e.g., 'server.local' for server)
        out_prefix: Output file prefix (e.g., 'certs/server' or 'certs/client')
    """
    
    # Load CA
    print(f"[+] Loading Root CA...")
    ca_key, ca_cert = load_ca()
    
    # Generate entity private key
    print(f"[+] Generating {entity_type} private key (2048-bit RSA)...")
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # Create subject
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"PK"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"Islamabad"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, u"Islamabad"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, f"SecureChat {entity_type.title()}"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    
    # Build certificate
    print(f"[+] Creating {entity_type} certificate signed by CA...")
    builder = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        ca_cert.subject
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.utcnow()
    ).not_valid_after(
        datetime.datetime.utcnow() + datetime.timedelta(days=365)  # 1 year
    ).add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True,
    ).add_extension(
        x509.KeyUsage(
            digital_signature=True,
            key_encipherment=True,
            content_commitment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False
        ),
        critical=True,
    )
    
    # Add Subject Alternative Name for server
    if entity_type == "server":
        builder = builder.add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(common_name),
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))
            ]),
            critical=False,
        )
    
    cert = builder.sign(ca_key, hashes.SHA256(), default_backend())
    
    # Determine output paths
    if out_prefix:
        key_path = f"{out_prefix}_private_key.pem"
        cert_path = f"{out_prefix}_cert.pem"
    else:
        key_path = f"certs/{entity_type}_private_key.pem"
        cert_path = f"certs/{entity_type}_cert.pem"
    
    # Ensure directory exists
    os.makedirs(os.path.dirname(key_path) if os.path.dirname(key_path) else '.', exist_ok=True)
    
    # Save private key
    with open(key_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))
    print(f"[+] {entity_type.title()} private key saved to: {key_path}")
    
    # Save certificate
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"[+] {entity_type.title()} certificate saved to: {cert_path}")
    
    print(f"\n[SUCCESS] {entity_type.title()} certificate created successfully!")
    return key_path, cert_path

if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description='Generate client or server certificate')
    parser.add_argument('--cn', '--common-name', dest='cn', required=True,
                        help='Common Name for the certificate (e.g., server.local, client.local)')
    parser.add_argument('--out', dest='out', required=True,
                        help='Output prefix (e.g., certs/server or certs/client)')
    parser.add_argument('--type', dest='type', choices=['server', 'client'], required=True,
                        help='Certificate type: server or client')
    
    args = parser.parse_args()
    
    # Determine entity type from type argument
    entity_type = args.type.lower()
    common_name = args.cn
    out_prefix = args.out
    
    # Generate certificate with output prefix
    key_path, cert_path = generate_certificate(entity_type, common_name, out_prefix)