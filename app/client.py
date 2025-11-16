"""Client skeleton — plain TCP; no TLS. See assignment spec."""

import socket
import json
import os
import hashlib
import getpass
from typing import Optional
from app.common.protocol import (
    Hello, ServerHello, Register, RegisterResponse, Login, LoginResponse,
    SaltRequest, SaltResponse, DHClient, DHServer, Message, MessageResponse,
    Receipt, Error, ClientCert
)
from app.common.utils import b64e, b64d, sha256_hex, now_ms
from app.crypto.pki import load_ca_cert, validate_cert, extract_public_key, load_cert_from_bytes, load_cert
from app.crypto.dh import generate_dh_params, generate_dh_keypair, compute_shared_secret, derive_session_key
from app.crypto.aes import encrypt, decrypt
from app.crypto.sign import sign, load_private_key, verify
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import dh


class SecureChatClient:
    def __init__(self, host='localhost', port=8888):
        self.host = host
        self.port = port
        self.socket = None
        self.ca_cert = None
        self.client_cert = None
        self.client_key = None
        self.server_cert = None
        self.server_public_key = None
        self.session_key = None
        self.dh_private_key = None
        self.seqno = 0
        self.username = None
        
    def load_certificates(self):
        """Load client certificate and CA certificate."""
        try:
            self.ca_cert = load_ca_cert()
            self.client_cert = load_cert("certs/client_cert.pem")
            self.client_key = load_private_key("certs/client_private_key.pem")
            print("[+] Client certificates loaded")
        except Exception as e:
            print(f"[-] Error loading certificates: {e}")
            raise
    
    def connect(self):
        """Connect to server."""
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.connect((self.host, self.port))
        print(f"[+] Connected to server at {self.host}:{self.port}")
    
    def receive_message(self):
        """Receive a JSON message from socket."""
        length_bytes = self.socket.recv(4)
        if not length_bytes:
            return None
        length = int.from_bytes(length_bytes, 'big')
        data = b''
        while len(data) < length:
            chunk = self.socket.recv(length - len(data))
            if not chunk:
                return None
            data += chunk
        return data.decode('utf-8')
    
    def send_message(self, message_json: str):
        """Send a JSON message over socket."""
        message_bytes = message_json.encode('utf-8')
        length = len(message_bytes)
        self.socket.sendall(length.to_bytes(4, 'big') + message_bytes)
    
    def authenticate(self):
        """Handle authentication (register or login)."""
        print("\n=== Authentication ===")
        choice = input("Register (r) or Login (l)? ").strip().lower()
        
        if choice == 'r':
            # Registration
            email = input("Email: ").strip()
            username = input("Username: ").strip()
            password = getpass.getpass("Password: ")
            
            # Request salt from server
            salt_req = SaltRequest(email=email)
            self.send_message(salt_req.model_dump_json())
            
            salt_resp_data = self.receive_message()
            salt_resp = SaltResponse(**json.loads(salt_resp_data))
            salt = b64d(salt_resp.salt)
            
            # Compute password hash
            pwd_hash = sha256_hex(salt + password.encode())
            
            # Send registration
            reg = Register(
                email=email,
                username=username,
                salt=b64e(salt),
                pwd_hash=pwd_hash
            )
            self.send_message(reg.model_dump_json())
            
            # Receive response
            resp_data = self.receive_message()
            resp = RegisterResponse(**json.loads(resp_data))
            
            if resp.success:
                print(f"[+] {resp.message}")
                self.username = username
                return True
            else:
                print(f"[-] {resp.message}")
                return False
        
        elif choice == 'l':
            # Login
            email = input("Email: ").strip()
            password = getpass.getpass("Password: ")
            
            # Get salt from server (would be stored, but for simplicity we request it)
            # In real implementation, salt would be retrieved from server first
            salt_req = SaltRequest(email=email)
            self.send_message(salt_req.model_dump_json())
            
            salt_resp_data = self.receive_message()
            salt_resp = SaltResponse(**json.loads(salt_resp_data))
            salt = b64d(salt_resp.salt)
            
            # Compute password hash
            pwd_hash = sha256_hex(salt + password.encode())
            
            # Send login
            login = Login(email=email, pwd_hash=pwd_hash)
            self.send_message(login.model_dump_json())
            
            # Receive response
            resp_data = self.receive_message()
            resp = LoginResponse(**json.loads(resp_data))
            
            if resp.success:
                print(f"[+] {resp.message}")
                self.username = resp.username
                return True
            else:
                print(f"[-] {resp.message}")
                return False
        
        return False
    
    def establish_session_key(self):
        """Establish session key via DH key exchange."""
        # Step 1: Receive server DH public value with parameters
        dh_server_data = self.receive_message()
        dh_server = DHServer(**json.loads(dh_server_data))
        server_public_bytes = b64d(dh_server.public_value)
        p_bytes = b64d(dh_server.p)
        g = dh_server.g
        
        # Step 2: Reconstruct DH parameters from server
        p_int = int.from_bytes(p_bytes, 'big')
        param_numbers = dh.DHParameterNumbers(p_int, g)
        dh_params = param_numbers.parameters(default_backend())
        
        # Step 3: Reconstruct server public key
        server_public_numbers = dh.DHPublicNumbers(
            int.from_bytes(server_public_bytes, 'big'),
            param_numbers
        )
        server_public_key = server_public_numbers.public_key(default_backend())
        
        # Step 4: Generate client keypair with server's parameters
        dh_private, dh_public = generate_dh_keypair(dh_params)
        self.dh_private_key = dh_private
        
        # Step 5: Send client public value
        client_public_numbers = dh_public.public_numbers()
        client_public_bytes = client_public_numbers.y.to_bytes(
            (client_public_numbers.y.bit_length() + 7) // 8, 'big'
        )
        dh_client = DHClient(public_value=b64e(client_public_bytes))
        self.send_message(dh_client.model_dump_json())
        
        # Step 6: Compute shared secret and derive session key
        shared_secret = compute_shared_secret(dh_private, server_public_key)
        self.session_key = derive_session_key(shared_secret)
        print("[+] Session key established")
    
    def send_message_encrypted(self, text: str):
        """Send an encrypted message."""
        if not self.session_key:
            print("[-] No session key established")
            return False
        
        self.seqno += 1
        
        # Encrypt message
        plaintext = text.encode('utf-8')
        ciphertext = encrypt(plaintext, self.session_key)
        
        # Sign ciphertext
        signature = sign(ciphertext, self.client_key)
        
        # Create message
        msg = Message(
            seqno=self.seqno,
            ciphertext=b64e(ciphertext),
            signature=b64e(signature)
        )
        
        self.send_message(msg.model_dump_json())
        
        # Receive response
        resp_data = self.receive_message()
        resp_dict = json.loads(resp_data)
        
        if resp_dict.get('msg_type') == 'message_response':
            resp = MessageResponse(**resp_dict)
            if resp.success:
                print("[+] Message sent successfully")
                return True
            else:
                print(f"[-] Error: {resp.error}")
                return False
        elif resp_dict.get('msg_type') == 'error':
            error = Error(**resp_dict)
            print(f"[-] Error: {error.error_code} - {error.message}")
            return False
        
        return False
    
    def receive_message_encrypted(self):
        """Receive and decrypt a message."""
        if not self.session_key:
            return None
        
        msg_data = self.receive_message()
        if not msg_data:
            return None
        
        msg_dict = json.loads(msg_data)
        
        if msg_dict.get('msg_type') == 'message':
            msg = Message(**msg_dict)
            
            # Decrypt
            ciphertext = b64d(msg.ciphertext)
            try:
                plaintext = decrypt(ciphertext, self.session_key)
                message_text = plaintext.decode('utf-8')
                
                # Verify signature using server's public key
                signature = b64d(msg.signature)
                if not verify(ciphertext, signature, self.server_public_key):
                    print("[-] Signature verification failed!")
                    return None
                
                return message_text
            except Exception as e:
                print(f"[-] Decryption failed: {e}")
                return None
        
        return None
    
    def run(self):
        """Run the client."""
        try:
            # Load certificates
            self.load_certificates()
            
            # Connect to server
            self.connect()
            
            # Send Hello
            client_id = f"client_{now_ms()}"
            hello = Hello(client_id=client_id)
            self.send_message(hello.model_dump_json())
            print("[*] Sent Hello")
            
            # Receive ServerHello
            server_hello_data = self.receive_message()
            server_hello = ServerHello(**json.loads(server_hello_data))
            print("[*] Received ServerHello")
            
            # Validate server certificate
            server_cert_bytes = b64d(server_hello.server_cert)
            self.server_cert = load_cert_from_bytes(server_cert_bytes)
            
            is_valid, error_msg = validate_cert(self.server_cert, self.ca_cert, expected_cn="server.local")
            if not is_valid:
                error = Error(error_code="BAD_CERT", message=error_msg)
                print(f"[-] Certificate validation failed: {error_msg}")
                return
            
            print("[+] Server certificate validated")
            self.server_public_key = extract_public_key(self.server_cert)
            
            # Authenticate
            if not self.authenticate():
                return
            
            # Send client certificate for signature verification
            client_cert_pem = self.client_cert.public_bytes(encoding=serialization.Encoding.PEM)
            client_cert_msg = ClientCert(client_cert=b64e(client_cert_pem))
            self.send_message(client_cert_msg.model_dump_json())
            print("[*] Sent client certificate")
            
            # Establish session key (DH key exchange)
            self.establish_session_key()
            
            # Chat loop
            print("\n=== Secure Chat ===")
            print("Type messages (or 'quit' to exit, 'receipt' to get session receipt)")
            
            while True:
                user_input = input(f"[{self.username}]> ").strip()
                
                if user_input.lower() == 'quit':
                    break
                
                if user_input.lower() == 'receipt':
                    # Request receipt
                    receipt_req = {"msg_type": "receipt_request"}
                    self.send_message(json.dumps(receipt_req))
                    
                    receipt_data = self.receive_message()
                    receipt = Receipt(**json.loads(receipt_data))
                    print(f"\n[+] Session Receipt:")
                    print(f"    Session ID: {receipt.session_id}")
                    print(f"    Transcript Hash: {receipt.transcript_hash}")
                    print(f"    Signature: {receipt.signature[:50]}...")
                    print(f"    Timestamp: {receipt.timestamp}")
                    
                    # Verify receipt signature
                    if verify(
                        receipt.transcript_hash.encode(),
                        b64d(receipt.signature),
                        self.server_public_key
                    ):
                        print("[+] Receipt signature verified")
                    else:
                        print("[-] Receipt signature verification failed")
                    break
                
                if user_input:
                    # Send message
                    self.send_message_encrypted(user_input)
                    
                    # Receive echo (if any)
                    echo = self.receive_message_encrypted()
                    if echo:
                        print(f"[Server Echo]: {echo}")
        
        except Exception as e:
            print(f"[-] Error: {e}")
            import traceback
            traceback.print_exc()
        finally:
            if self.socket:
                self.socket.close()
            print("[+] Disconnected")


def main():
    client = SecureChatClient()
    client.run()


if __name__ == "__main__":
    from app.crypto.pki import load_cert
    main()
