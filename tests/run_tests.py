#!/usr/bin/env python3
"""
Simple test runner that doesn't require user input
"""

import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from test_security_properties import TestClient, print_wireshark_instructions

def main():
    """Run all tests automatically"""
    print("\n" + "="*60)
    print("SECURITY PROPERTIES TEST SUITE")
    print("="*60)
    print("\n[!] Make sure the server is running!")
    print("    Run: python -m app.server\n")
    
    results = {}
    
    # Test 1: BAD_CERT
    print("\n[TEST 1/4] Starting BAD_CERT test...")
    client1 = TestClient()
    results['BAD_CERT'] = client1.test_bad_cert()
    
    # Test 2: SIG_FAIL
    print("\n[TEST 2/4] Starting SIG_FAIL test...")
    client2 = TestClient()
    results['SIG_FAIL'] = client2.test_sig_fail()
    
    # Test 3: REPLAY
    print("\n[TEST 3/4] Starting REPLAY test...")
    client3 = TestClient()
    results['REPLAY'] = client3.test_replay()
    
    # Test 4: Transcript + Receipt
    print("\n[TEST 4/4] Starting Transcript + Receipt test...")
    client4 = TestClient()
    results['TRANSCRIPT_RECEIPT'] = client4.test_transcript_receipt()
    
    # Print summary
    print("\n" + "="*60)
    print("TEST SUMMARY")
    print("="*60)
    for test_name, passed in results.items():
        status = "✓ PASS" if passed else "✗ FAIL"
        print(f"{test_name:20} : {status}")
    
    all_passed = all(results.values())
    print("\n" + "="*60)
    if all_passed:
        print("✓ ALL TESTS PASSED!")
    else:
        print("✗ SOME TESTS FAILED - Review output above")
    print("="*60)
    
    # Wireshark instructions
    print_wireshark_instructions()
    
    return 0 if all_passed else 1

if __name__ == "__main__":
    sys.exit(main())

