#!/usr/bin/env python3
"""
Test CRC-16/CMS implementation.

CRC-16/CMS parameters:
- Polynomial: 0x1021
- Init: 0xFFFF
- Reflect input: False
- Reflect output: False
- XOR out: 0x0000

This script verifies:
1. CRC calculation matches known values
2. Reverse CRC (finding bytes to achieve target CRC) works correctly
"""

POLY = 0x1021
INIT = 0xFFFF

def crc16_cms(data: bytes) -> int:
    """Calculate CRC-16/CMS for data."""
    crc = INIT
    for byte in data:
        crc ^= (byte << 8)
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ POLY) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc

def find_append_bytes(data: bytes, target_crc: int = 0xFFFF) -> bytes:
    """Find 2 bytes that when appended to data produce target CRC."""
    current_crc = crc16_cms(data)

    # Brute force search - try all 65536 combinations
    for b0 in range(256):
        for b1 in range(256):
            test_data = data + bytes([b0, b1])
            if crc16_cms(test_data) == target_crc:
                return bytes([b0, b1])

    raise ValueError("Could not find append bytes (should never happen)")

def test_crc_calculation():
    """Test CRC calculation with known values."""
    print("Test 1: CRC calculation with known values")

    # CRC-16/CMS of "123456789" should be 0x29B1
    test_data = b"123456789"
    crc = crc16_cms(test_data)
    expected = 0x29B1

    print(f"  CRC('123456789') = 0x{crc:04X} (expected 0x{expected:04X})")
    assert crc == expected, f"CRC calculation failed! Got 0x{crc:04X}, expected 0x{expected:04X}"
    print("  ✓ PASS\n")

def test_reverse_crc():
    """Test finding bytes to achieve target CRC."""
    print("Test 2: Reverse CRC (finding bytes to achieve target CRC)")

    # Test case 1: Simple data
    data1 = bytes([0x01, 0x02, 0x03, 0x04, 0x05])
    target1 = 0xFFFF

    append1 = find_append_bytes(data1, target1)
    result1 = crc16_cms(data1 + append1)

    print(f"  Data: {' '.join(f'{b:02X}' for b in data1)}")
    print(f"  Append bytes: {' '.join(f'{b:02X}' for b in append1)}")
    print(f"  Result CRC: 0x{result1:04X} (target: 0x{target1:04X})")
    assert result1 == target1, f"Reverse CRC failed! Got 0x{result1:04X}, expected 0x{target1:04X}"
    print("  ✓ PASS\n")

    # Test case 2: All 0xFF data (like stager password background)
    data2 = bytes([0xFF] * 27)
    target2 = 0xFFFF

    append2 = find_append_bytes(data2, target2)
    result2 = crc16_cms(data2 + append2)

    print(f"  Data: 27 bytes of 0xFF")
    print(f"  Append bytes: {' '.join(f'{b:02X}' for b in append2)}")
    print(f"  Result CRC: 0x{result2:04X} (target: 0x{target2:04X})")
    assert result2 == target2, f"Reverse CRC failed! Got 0x{result2:04X}, expected 0x{target2:04X}"
    print("  ✓ PASS\n")

    # Test case 3: Random data to 0x1234
    data3 = bytes([0xAB, 0xCD, 0xEF, 0x00, 0x11, 0x22])
    target3 = 0x1234

    append3 = find_append_bytes(data3, target3)
    result3 = crc16_cms(data3 + append3)

    print(f"  Data: {' '.join(f'{b:02X}' for b in data3)}")
    print(f"  Append bytes: {' '.join(f'{b:02X}' for b in append3)}")
    print(f"  Result CRC: 0x{result3:04X} (target: 0x{target3:04X})")
    assert result3 == target3, f"Reverse CRC failed! Got 0x{result3:04X}, expected 0x{target3:04X}"
    print("  ✓ PASS\n")

def test_old_xor_method():
    """Show that the old XOR method is WRONG."""
    print("Test 3: Demonstrate XOR method is incorrect")

    data = bytes([0xFF] * 27)
    target = 0xFFFF

    current_crc = crc16_cms(data)
    xor_value = current_crc ^ target

    # Old (WRONG) method
    wrong_append = bytes([xor_value & 0xFF, (xor_value >> 8) & 0xFF])
    wrong_result = crc16_cms(data + wrong_append)

    print(f"  Data CRC: 0x{current_crc:04X}")
    print(f"  Target CRC: 0x{target:04X}")
    print(f"  XOR value: 0x{xor_value:04X}")
    print(f"  Old (XOR) append bytes: {wrong_append[0]:02X} {wrong_append[1]:02X}")
    print(f"  Result with old method: 0x{wrong_result:04X} (NOT 0xFFFF!)")

    # Correct method
    correct_append = find_append_bytes(data, target)
    correct_result = crc16_cms(data + correct_append)
    print(f"  Correct append bytes: {correct_append[0]:02X} {correct_append[1]:02X}")
    print(f"  Result with correct method: 0x{correct_result:04X}")
    print("  ✗ XOR method FAILS (as expected)\n")

if __name__ == "__main__":
    print("=" * 50)
    print("CRC-16/CMS Verification Tests")
    print("=" * 50 + "\n")

    test_crc_calculation()
    test_reverse_crc()
    test_old_xor_method()

    print("=" * 50)
    print("All tests completed!")
    print("=" * 50)
