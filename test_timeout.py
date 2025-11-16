#!/usr/bin/env python3
"""Test with socket timeout for debugging"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))

from tests.test_security_properties import TestClient
import socket

# Monkey-patch to add timeout
original_init = TestClient.__init__

def new_init(self, host='localhost', port=8888):
    original_init(self, host, port)

TestClient.__init__ = new_init

original_connect = TestClient.connect

def new_connect(self):
    original_connect(self)
    self.socket.settimeout(5.0)  # 5 second timeout

TestClient.connect = new_connect

def main():
    print("\n[*] Starting test with timeout...")
    
    client = TestClient()
    try:
        result = client.test_sig_fail()
        print(f"\n[*] Test result: {result}")
    except socket.timeout:
        print("\n[-] Socket timeout occurred!")
        import traceback
        traceback.print_exc()
    except Exception as e:
        print(f"\n[-] Error: {e}")
        import traceback
        traceback.print_exc()

if __name__ == '__main__':
    main()
