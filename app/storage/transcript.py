"""Append-only transcript + TranscriptHash helpers."""

import os
import json
from app.common.utils import sha256_hex, now_ms
from typing import List, Dict


class Transcript:
    """Append-only transcript for chat session."""
    
    def __init__(self, session_id: str, transcript_dir: str = "transcripts"):
        self.session_id = session_id
        self.transcript_dir = transcript_dir
        self.messages: List[Dict] = []
        os.makedirs(transcript_dir, exist_ok=True)
    
    def append_message(self, sender: str, message: str, seqno: int, timestamp: int = None):
        """
        Append a message to the transcript.
        
        Args:
            sender: Message sender (username)
            message: Message content
            seqno: Sequence number
            timestamp: Timestamp (defaults to now_ms())
        """
        if timestamp is None:
            timestamp = now_ms()
        
        entry = {
            "seqno": seqno,
            "timestamp": timestamp,
            "sender": sender,
            "message": message
        }
        self.messages.append(entry)
    
    def get_transcript_hash(self) -> str:
        """
        Compute SHA-256 hash of entire transcript.
        
        Returns:
            Hex-encoded hash string
        """
        # Serialize transcript to JSON (sorted keys for consistency)
        transcript_json = json.dumps(self.messages, sort_keys=True)
        transcript_bytes = transcript_json.encode('utf-8')
        return sha256_hex(transcript_bytes)
    
    def export_transcript(self, filename: str = None) -> str:
        """
        Export transcript to file.
        
        Args:
            filename: Output filename (defaults to session_id.transcript)
            
        Returns:
            Path to exported file
        """
        if filename is None:
            filename = f"{self.session_id}.transcript"
        
        filepath = os.path.join(self.transcript_dir, filename)
        
        transcript_data = {
            "session_id": self.session_id,
            "messages": self.messages,
            "transcript_hash": self.get_transcript_hash()
        }
        
        with open(filepath, 'w') as f:
            json.dump(transcript_data, f, indent=2)
        
        return filepath
    
    def get_all_messages(self) -> List[Dict]:
        """Get all messages in transcript."""
        return self.messages.copy()
