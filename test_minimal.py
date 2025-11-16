#!/usr/bin/env python3
"""Minimal test case for debugging"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))

from tests.test_security_properties import TestClient
import time

def main():
    print("\n[*] Starting minimal test...")
    
    # Test 2: SIG_FAIL
    print("\n[*] Running SIG_FAIL test...")
    client = TestClient()
    result = client.test_sig_fail()
    
    print(f"\n[*] Test result: {result}")

if __name__ == '__main__':
    main()
