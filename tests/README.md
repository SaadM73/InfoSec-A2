# Security Properties Testing

This directory contains test scripts to verify all security properties required for the assignment.

## Test Script

Run the comprehensive test suite:

```bash
python tests/test_security_properties.py
```

**Prerequisites:**
1. Server must be running: `python -m app.server`
2. Test user must be registered in the database
3. Certificates must be generated and in `certs/` directory

## Tests Covered

### 1. Encrypted Payloads (Wireshark Evidence)
- **Manual Test**: Use Wireshark to capture traffic
- **Instructions**: See output of test script
- **Expected**: All application data encrypted, no plaintext visible

### 2. BAD_CERT - Invalid Certificate Rejection
- **Test**: Attempts to validate a fake self-signed certificate
- **Expected**: Certificate validation fails with appropriate error
- **Evidence**: Error message showing certificate rejection

### 3. SIG_FAIL - Tampered Message Detection
- **Test**: Sends a message with flipped bit in ciphertext
- **Expected**: Server rejects message with `SIG_FAIL` error code
- **Evidence**: Error response with `error_code: "SIG_FAIL"`

### 4. REPLAY - Replay Attack Detection
- **Test**: Sends the same message twice with same sequence number
- **Expected**: Second message rejected with `REPLAY` error code
- **Evidence**: Error response with `error_code: "REPLAY"`

### 5. Transcript + Signed Session Receipt
- **Test**: Sends multiple messages, requests receipt
- **Expected**: Receives signed receipt with transcript hash
- **Evidence**: 
  - Receipt with valid signature
  - Transcript file in `transcripts/` directory
  - Signature verification succeeds

## Manual Testing Checklist

- [ ] Wireshark capture showing encrypted payloads only
- [ ] BAD_CERT test passes
- [ ] SIG_FAIL test passes  
- [ ] REPLAY test passes
- [ ] Transcript and receipt generated and verified

## Troubleshooting

**Test fails to connect:**
- Ensure server is running on port 8888
- Check firewall settings

**Certificate errors:**
- Ensure certificates are generated: `python scripts/gen_ca.py` and `python scripts/gen_cert.py`
- Check certificate paths in code

**Authentication errors:**
- Register a test user first using the client
- Or modify test to include registration/login flow

