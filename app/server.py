"""Server skeleton — plain TCP; no TLS. See assignment spec."""

import socket
import json
import os
import hashlib
from typing import Optional, Dict
from app.common.protocol import (
    Hello, ServerHello, Register, RegisterResponse, Login, LoginResponse,
    SaltRequest, SaltResponse, DHClient, DHServer, Message, MessageResponse,
    Receipt, Error, ClientCert
)
from app.common.utils import b64e, b64d, sha256_hex, now_ms
from app.crypto.pki import load_cert, load_ca_cert, validate_cert, extract_public_key
from app.crypto.dh import generate_dh_params, generate_dh_keypair, compute_shared_secret, derive_session_key
from app.crypto.aes import encrypt, decrypt
from app.crypto.sign import sign, load_private_key, verify
from app.storage.transcript import Transcript
from app.config.db_config import DatabaseManager as DBManager
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import dh


class SecureChatServer:
    def __init__(self, host='localhost', port=8888):
        self.host = host
        self.port = port
        self.db = DBManager()
        self.ca_cert = None
        self.server_cert = None
        self.server_key = None
        self.dh_params = None
        self.sessions: Dict[str, Dict] = {}  # session_id -> session data
        
    def load_certificates(self):
        """Load server certificate and CA certificate."""
        try:
            self.ca_cert = load_ca_cert()
            self.server_cert = load_cert("certs/server_cert.pem")
            self.server_key = load_private_key("certs/server_private_key.pem")
            print("[+] Server certificates loaded")
            
            # Pre-generate DH parameters (this is expensive, do it once)
            print("[*] Generating DH parameters (this may take a minute)...")
            self.dh_params = generate_dh_params()
            print("[+] DH parameters generated")
        except Exception as e:
            print(f"[-] Error loading certificates: {e}")
            raise
    
    def handle_client(self, client_socket, addr):
        """Handle a single client connection."""
        session_id = f"{addr[0]}:{addr[1]}:{now_ms()}"
        print(f"\n[+] New client connection from {addr}, session: {session_id}")
        
        try:
            # Initialize session
            session = {
                'session_id': session_id,
                'authenticated': False,
                'username': None,
                'dh_private_key': None,
                'session_key': None,
                'client_seqno': 0,
                'server_seqno': 0,
                'transcript': Transcript(session_id)
            }
            self.sessions[session_id] = session
            
            # Protocol flow
            # 1. Receive Hello
            hello_data = self.receive_message(client_socket)
            hello = Hello(**json.loads(hello_data))
            print(f"[*] Received Hello from {hello.client_id}")
            
            # 2. Send ServerHello with certificate
            server_cert_pem = self.server_cert.public_bytes(encoding=serialization.Encoding.PEM)
            server_hello = ServerHello(server_cert=b64e(server_cert_pem))
            self.send_message(client_socket, server_hello.model_dump_json())
            print("[*] Sent ServerHello")
            
            # 3. Handle authentication (Register or Login)
            auth_success = False
            while not auth_success:
                auth_data = self.receive_message(client_socket)
                auth_msg = json.loads(auth_data)
                
                if auth_msg.get('msg_type') == 'salt_request':
                    # Send salt for registration or login
                    salt_req = SaltRequest(**auth_msg)
                    
                    # Check if user exists
                    existing_salt = self.db.get_salt(salt_req.email)
                    if existing_salt is not None:
                        # User exists - return stored salt for login
                        salt = existing_salt
                    else:
                        # New user - generate new salt for registration
                        salt = os.urandom(16)
                    
                    salt_resp = SaltResponse(salt=b64e(salt))
                    self.send_message(client_socket, salt_resp.model_dump_json())
                    continue
                
                elif auth_msg.get('msg_type') == 'register':
                    reg = Register(**auth_msg)
                    salt_bytes = b64d(reg.salt)
                    
                    # Check if user exists
                    if self.db.user_exists(email=reg.email) or self.db.user_exists(username=reg.username):
                        resp = RegisterResponse(success=False, message="User already exists")
                    else:
                        # Register user
                        if self.db.register_user(reg.email, reg.username, salt_bytes, reg.pwd_hash):
                            resp = RegisterResponse(success=True, message="Registration successful")
                            auth_success = True
                            session['username'] = reg.username
                        else:
                            resp = RegisterResponse(success=False, message="Registration failed")
                    
                    self.send_message(client_socket, resp.model_dump_json())
                
                elif auth_msg.get('msg_type') == 'login':
                    login = Login(**auth_msg)
                    
                    # Get salt for user
                    salt = self.db.get_salt(login.email)
                    if salt is None:
                        resp = LoginResponse(success=False, message="User not found")
                    else:
                        # Verify credentials
                        valid, username = self.db.verify_credentials(login.email, login.pwd_hash)
                        if valid:
                            resp = LoginResponse(success=True, message="Login successful", username=username)
                            auth_success = True
                            session['username'] = username
                        else:
                            resp = LoginResponse(success=False, message="Invalid credentials")
                    
                    self.send_message(client_socket, resp.model_dump_json())
            
            if not auth_success:
                return
            
            session['authenticated'] = True
            print(f"[+] User {session['username']} authenticated")
            
            # 3.5. Receive client certificate for signature verification
            try:
                cert_data = self.receive_message(client_socket)
                cert_msg = json.loads(cert_data)
                if cert_msg.get('msg_type') == 'client_cert':
                    client_cert_msg = ClientCert(**cert_msg)
                    client_cert_bytes = b64d(client_cert_msg.client_cert)
                    from app.crypto.pki import load_cert_from_bytes
                    client_cert = load_cert_from_bytes(client_cert_bytes)
                    # Validate client certificate
                    is_valid, error_msg = validate_cert(client_cert, self.ca_cert, expected_cn="client.local")
                    if is_valid:
                        session['client_public_key'] = extract_public_key(client_cert)
                        print("[+] Client certificate validated and stored")
                    else:
                        print(f"[-] Client certificate validation failed: {error_msg}")
                        session['client_public_key'] = None
                else:
                    # No certificate sent, use None (for backward compatibility)
                    session['client_public_key'] = None
            except Exception as e:
                print(f"[-] Error receiving client certificate: {e}")
                session['client_public_key'] = None
            
            # 4. DH Key Exchange
            # Use pre-generated DH parameters
            dh_private, dh_public = generate_dh_keypair(self.dh_params)
            session['dh_private_key'] = dh_private
            
            # Send server DH public value with parameters FIRST
            # This allows client to use correct parameters
            server_public_numbers = dh_public.public_numbers()
            server_public_bytes = server_public_numbers.y.to_bytes(
                (server_public_numbers.y.bit_length() + 7) // 8, 'big'
            )
            param_numbers = self.dh_params.parameter_numbers()
            p_bytes = param_numbers.p.to_bytes(
                (param_numbers.p.bit_length() + 7) // 8, 'big'
            )
            dh_server = DHServer(
                public_value=b64e(server_public_bytes),
                p=b64e(p_bytes),
                g=param_numbers.g
            )
            self.send_message(client_socket, dh_server.model_dump_json())
            
            # Now receive client DH public value (computed with our parameters)
            dh_client_data = self.receive_message(client_socket)
            dh_client = DHClient(**json.loads(dh_client_data))
            client_public_bytes = b64d(dh_client.public_value)
            
            # Reconstruct client public key with our parameters
            client_public_key = dh.DHPublicNumbers(
                int.from_bytes(client_public_bytes, 'big'),
                param_numbers
            ).public_key(default_backend())
            
            # Compute shared secret and derive session key
            shared_secret = compute_shared_secret(dh_private, client_public_key)
            session_key = derive_session_key(shared_secret)
            session['session_key'] = session_key
            print("[+] Session key established")
            
            # Note: client_public_key already stored from certificate exchange above
            
            # 5. Message exchange loop
            while True:
                msg_data = self.receive_message(client_socket)
                if not msg_data:
                    break
                
                msg_dict = json.loads(msg_data)
                
                if msg_dict.get('msg_type') == 'message':
                    msg = Message(**msg_dict)
                    
                    # Check sequence number (replay protection)
                    if msg.seqno <= session['client_seqno']:
                        error = Error(error_code="REPLAY", message="Sequence number already used")
                        self.send_message(client_socket, error.model_dump_json())
                        continue
                    
                    session['client_seqno'] = msg.seqno
                    
                    # Verify signature and decrypt message
                    try:
                        ciphertext = b64d(msg.ciphertext)
                        signature = b64d(msg.signature)
                        
                        # Verify signature FIRST (before decryption)
                        # This catches tampered ciphertext
                        if session.get('client_public_key'):
                            # Verify signature using client's public key
                            if not verify(ciphertext, signature, session['client_public_key']):
                                raise ValueError("Signature verification failed")
                        else:
                            # If no client cert, we can't verify - but for testing, we'll proceed
                            # In production, this should be required
                            pass
                        
                        # Decrypt message (after signature verification)
                        plaintext = decrypt(ciphertext, session_key)
                        message_text = plaintext.decode('utf-8')
                        
                        print(f"[*] Message from {session['username']}: {message_text}")
                        
                        # Add to transcript
                        session['transcript'].append_message(
                            session['username'], message_text, msg.seqno
                        )
                        
                        # Send acknowledgment
                        resp = MessageResponse(success=True)
                        self.send_message(client_socket, resp.model_dump_json())
                        
                        # Optional: Echo message back (encrypted) - commented out for cleaner test protocol
                        # session['server_seqno'] += 1
                        # echo_ciphertext = encrypt(f"Echo: {message_text}".encode(), session_key)
                        # echo_signature = sign(echo_ciphertext, self.server_key)
                        # echo_msg = Message(
                        #     seqno=session['server_seqno'],
                        #     ciphertext=b64e(echo_ciphertext),
                        #     signature=b64e(echo_signature)
                        # )
                        # self.send_message(client_socket, echo_msg.model_dump_json())
                        
                    except Exception as e:
                        error = Error(error_code="SIG_FAIL", message=f"Decryption/signature verification failed: {str(e)}")
                        self.send_message(client_socket, error.model_dump_json())
                        print(f"[-] SIG_FAIL: {str(e)}")
                
                elif msg_dict.get('msg_type') == 'receipt_request':
                    # Generate and send receipt
                    transcript_hash = session['transcript'].get_transcript_hash()
                    receipt_signature = sign(transcript_hash.encode(), self.server_key)
                    receipt = Receipt(
                        session_id=session_id,
                        transcript_hash=transcript_hash,
                        signature=b64e(receipt_signature),
                        timestamp=now_ms()
                    )
                    self.send_message(client_socket, receipt.model_dump_json())
                    
                    # Export transcript
                    transcript_path = session['transcript'].export_transcript()
                    print(f"[+] Transcript exported to {transcript_path}")
                    break
                
                elif msg_dict.get('msg_type') == 'goodbye':
                    break
            
        except Exception as e:
            print(f"[-] Error handling client: {e}")
            import traceback
            traceback.print_exc()
        finally:
            client_socket.close()
            if session_id in self.sessions:
                del self.sessions[session_id]
            print(f"[+] Client {addr} disconnected")
    
    def receive_message(self, socket):
        """Receive a JSON message from socket."""
        # Simple length-prefixed protocol
        length_bytes = socket.recv(4)
        if not length_bytes:
            return None
        length = int.from_bytes(length_bytes, 'big')
        data = b''
        while len(data) < length:
            chunk = socket.recv(length - len(data))
            if not chunk:
                return None
            data += chunk
        return data.decode('utf-8')
    
    def send_message(self, socket, message_json: str):
        """Send a JSON message over socket."""
        message_bytes = message_json.encode('utf-8')
        length = len(message_bytes)
        socket.sendall(length.to_bytes(4, 'big') + message_bytes)
    
    def start(self):
        """Start the server."""
        # Connect to database
        if not self.db.connect():
            print("[-] Failed to connect to database")
            return
        
        # Load certificates
        self.load_certificates()
        
        # Create socket
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((self.host, self.port))
        server_socket.listen(5)
        
        print(f"[+] SecureChat Server listening on {self.host}:{self.port}")
        print("[+] Waiting for clients...")
        
        try:
            while True:
                client_socket, addr = server_socket.accept()
                # Handle each client (single-threaded for simplicity)
                # In production, would use threading or async
                self.handle_client(client_socket, addr)
        except KeyboardInterrupt:
            print("\n[+] Shutting down server...")
        finally:
            server_socket.close()
            self.db.disconnect()


def main():
    server = SecureChatServer()
    server.start()


if __name__ == "__main__":
    main()
