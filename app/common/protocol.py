"""Pydantic models: hello, server_hello, register, login, dh_client, dh_server, msg, receipt."""

from pydantic import BaseModel, Field
from typing import Optional


class Hello(BaseModel):
    """Client initial greeting message."""
    msg_type: str = "hello"
    client_id: str = Field(..., description="Client identifier")


class ServerHello(BaseModel):
    """Server response with certificate."""
    msg_type: str = "server_hello"
    server_cert: str = Field(..., description="Base64-encoded X.509 certificate")


class Register(BaseModel):
    """User registration request."""
    msg_type: str = "register"
    email: str
    username: str
    salt: str = Field(..., description="Base64-encoded 16-byte salt")
    pwd_hash: str = Field(..., description="Hex-encoded SHA256(salt||password)")


class RegisterResponse(BaseModel):
    """Response to registration request."""
    msg_type: str = "register_response"
    success: bool
    message: str


class Login(BaseModel):
    """User authentication request."""
    msg_type: str = "login"
    email: str
    pwd_hash: str = Field(..., description="Hex-encoded SHA256(salt||password)")


class LoginResponse(BaseModel):
    """Response to login request."""
    msg_type: str = "login_response"
    success: bool
    message: str
    username: Optional[str] = None


class ClientCert(BaseModel):
    """Client certificate for signature verification."""
    msg_type: str = "client_cert"
    client_cert: str = Field(..., description="Base64-encoded X.509 certificate")


class SaltRequest(BaseModel):
    """Request salt for password hashing."""
    msg_type: str = "salt_request"
    email: str


class SaltResponse(BaseModel):
    """Response with salt."""
    msg_type: str = "salt_response"
    salt: str = Field(..., description="Base64-encoded salt")


class DHClient(BaseModel):
    """Client Diffie-Hellman public value."""
    msg_type: str = "dh_client"
    public_value: str = Field(..., description="Base64-encoded DH public value")


class DHServer(BaseModel):
    """Server Diffie-Hellman public value."""
    msg_type: str = "dh_server"
    public_value: str = Field(..., description="Base64-encoded DH public value")
    p: str = Field(..., description="Base64-encoded DH parameter p")
    g: int = Field(..., description="DH parameter g (generator)")


class Message(BaseModel):
    """Encrypted chat message with signature."""
    msg_type: str = "message"
    seqno: int = Field(..., description="Sequence number for replay protection")
    ciphertext: str = Field(..., description="Base64-encoded AES-encrypted message")
    signature: str = Field(..., description="Base64-encoded RSA signature")


class MessageResponse(BaseModel):
    """Response to message (acknowledgment or error)."""
    msg_type: str = "message_response"
    success: bool
    error: Optional[str] = None


class Receipt(BaseModel):
    """Session receipt with transcript hash and signature."""
    msg_type: str = "receipt"
    session_id: str
    transcript_hash: str = Field(..., description="SHA256 hash of transcript")
    signature: str = Field(..., description="Base64-encoded RSA signature of transcript_hash")
    timestamp: int = Field(..., description="Timestamp in milliseconds")


class Error(BaseModel):
    """Error message."""
    msg_type: str = "error"
    error_code: str = Field(..., description="Error code: BAD_CERT, SIG_FAIL, REPLAY, etc.")
    message: str
