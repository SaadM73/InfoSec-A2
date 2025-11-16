# SecureChat Assignment #2 - Development Workflow Plan

## Overview
This document outlines a step-by-step workflow to complete the SecureChat assignment with approximately 10 meaningful commits.

## Commit Strategy

### Commit 1: Setup and Utility Functions
**Goal**: Establish foundation with helper utilities
- Implement `app/common/utils.py`:
  - `now_ms()` - Get current timestamp in milliseconds
  - `b64e()` / `b64d()` - Base64 encode/decode
  - `sha256_hex()` - SHA-256 hash to hex string
- **Files Modified**: `app/common/utils.py`
- **Test**: Verify utility functions work correctly

### Commit 2: Protocol Message Models
**Goal**: Define all Pydantic models for protocol messages
- Implement `app/common/protocol.py`:
  - `Hello` - Client initial greeting
  - `ServerHello` - Server response with certificate
  - `Register` - User registration request
  - `Login` - User authentication request
  - `DHClient` - Client DH public value
  - `DHServer` - Server DH public value
  - `Message` - Encrypted chat message with signature
  - `Receipt` - Session receipt with transcript hash
- **Files Modified**: `app/common/protocol.py`
- **Test**: Verify models serialize/deserialize correctly

### Commit 3: Cryptographic Primitives - AES
**Goal**: Implement AES-128 encryption/decryption
- Implement `app/crypto/aes.py`:
  - `encrypt()` - AES-128-ECB with PKCS#7 padding
  - `decrypt()` - AES-128-ECB with PKCS#7 unpadding
- **Files Modified**: `app/crypto/aes.py`
- **Test**: Encrypt/decrypt test vectors

### Commit 4: Cryptographic Primitives - Diffie-Hellman
**Goal**: Implement DH key exchange and key derivation
- Implement `app/crypto/dh.py`:
  - `generate_dh_params()` - Generate DH parameters (p, g)
  - `generate_dh_keypair()` - Generate private/public key pair
  - `compute_shared_secret()` - Compute shared secret
  - `derive_session_key()` - Trunc16(SHA256(Ks)) for AES key
- **Files Modified**: `app/crypto/dh.py`
- **Test**: Verify key exchange produces same session key

### Commit 5: Cryptographic Primitives - PKI Validation
**Goal**: Implement X.509 certificate validation
- Implement `app/crypto/pki.py`:
  - `load_cert()` - Load certificate from PEM
  - `validate_cert()` - Check CA signature, validity, CN
  - `extract_public_key()` - Extract RSA public key from cert
- **Files Modified**: `app/crypto/pki.py`
- **Test**: Validate valid cert, reject invalid/expired certs

### Commit 6: Cryptographic Primitives - RSA Signing
**Goal**: Implement RSA signature generation and verification
- Implement `app/crypto/sign.py`:
  - `sign()` - RSA PKCS#1 v1.5 SHA-256 signing
  - `verify()` - RSA signature verification
- **Files Modified**: `app/crypto/sign.py`
- **Test**: Sign message, verify signature, detect tampering

### Commit 7: Database Layer
**Goal**: Implement user storage and authentication
- Implement `app/storage/db.py`:
  - User registration with salted password hashing
  - User login verification
  - Database initialization
- **Files Modified**: `app/storage/db.py`
- **Test**: Register users, verify login, test salt uniqueness

### Commit 8: Transcript Storage
**Goal**: Implement append-only transcript with hash
- Implement `app/storage/transcript.py`:
  - `append_message()` - Add message to transcript
  - `get_transcript_hash()` - Compute SHA-256 of transcript
  - `export_transcript()` - Export transcript for receipt
- **Files Modified**: `app/storage/transcript.py`
- **Test**: Verify transcript integrity, hash consistency

### Commit 9: Server Implementation
**Goal**: Implement complete server workflow
- Implement `app/server.py`:
  - TCP server setup
  - Certificate exchange (ServerHello)
  - User registration/login
  - DH key exchange
  - Message handling with encryption/decryption
  - Signature verification
  - Sequence number tracking (replay protection)
  - Transcript management
  - Session receipt generation
- **Files Modified**: `app/server.py`
- **Test**: Server accepts connections, handles protocol flow

### Commit 10: Client Implementation
**Goal**: Implement complete client workflow
- Implement `app/client.py`:
  - TCP client connection
  - Certificate validation
  - User registration/login
  - DH key exchange
  - Encrypted message sending with signatures
  - Message receiving and decryption
  - Signature verification
  - Sequence number management
  - Session receipt verification
- **Files Modified**: `app/client.py`
- **Test**: Client connects, authenticates, sends/receives messages

### Commit 11: Integration Testing and Bug Fixes
**Goal**: End-to-end testing and refinement
- Fix any integration issues
- Add error handling improvements
- Test security properties:
  - Encrypted payloads (Wireshark)
  - Invalid cert rejection
  - Tamper detection (SIG_FAIL)
  - Replay protection (REPLAY)
  - Non-repudiation (signed receipts)
- **Files Modified**: Various (bug fixes)
- **Test**: Full system test, security property verification

## Development Order Summary

1. **Foundation** (Commits 1-2): Utilities and protocol models
2. **Cryptography** (Commits 3-6): AES, DH, PKI, Signing
3. **Storage** (Commits 7-8): Database and transcripts
4. **Application** (Commits 9-10): Server and client
5. **Polish** (Commit 11): Testing and fixes

## Testing Checklist

After completion, verify:
- [ ] Wireshark shows encrypted payloads (no plaintext)
- [ ] Invalid/self-signed certificates are rejected (BAD_CERT)
- [ ] Tampered messages fail signature verification (SIG_FAIL)
- [ ] Replayed messages are rejected (REPLAY)
- [ ] Transcripts can be exported and verified
- [ ] Session receipts are signed and verifiable (non-repudiation)

## Notes

- Each commit should be meaningful and focused on a single component
- Test each component before moving to the next
- Keep commits atomic (one logical change per commit)
- Write clear commit messages describing what was implemented
- Ensure `.gitignore` excludes secrets, certs, and `.env` files

