#!/usr/bin/env python3
"""Automated version of security properties test (no interactive input)"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))

from tests.test_security_properties import TestClient, print_wireshark_instructions

def main():
    """Run all security property tests"""
    print("\n" + "="*60)
    print("SECURITY PROPERTIES TEST SUITE")
    print("="*60)
    
    results = {}
    
    # Test 1: BAD_CERT
    print("\n[*] Running Test 1: BAD_CERT...")
    client1 = TestClient()
    results['BAD_CERT'] = client1.test_bad_cert()
    
    # Test 2: SIG_FAIL
    print("\n[*] Running Test 2: SIG_FAIL...")
    client2 = TestClient()
    results['SIG_FAIL'] = client2.test_sig_fail()
    
    # Test 3: REPLAY
    print("\n[*] Running Test 3: REPLAY...")
    client3 = TestClient()
    results['REPLAY'] = client3.test_replay()
    
    # Test 4: Transcript + Receipt
    print("\n[*] Running Test 4: TRANSCRIPT_RECEIPT...")
    client4 = TestClient()
    results['TRANSCRIPT_RECEIPT'] = client4.test_transcript_receipt()
    
    # Print summary
    print("\n" + "="*60)
    print("TEST SUMMARY")
    print("="*60)
    for test_name, result in results.items():
        status = "PASS" if result else "FAIL"
        print(f"{test_name:20s} : {status}")
    
    # Check if all passed
    if all(results.values()):
        print("\n" + "="*60)
        print("ALL TESTS PASSED!")
        print("="*60)
    else:
        print("\n" + "="*60)
        print("SOME TESTS FAILED - Review output above")
        print("="*60)
    
    print_wireshark_instructions()

if __name__ == '__main__':
    main()
