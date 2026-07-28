#!/usr/bin/env python3

# dynamic lv0 timebase patcher for overclocked systems
# limitations are 3.8ghz unless you bump up RefDiv to 6
# this is impossible to fix dynamically since we don't have space for two extra ld and mr instructions

# sagemono 2026

import sys
import struct
import os


# anchor pattern: the hardcoded 79800000 constant (lis r5, 0x04C1 ... ori r5, r5, 0xA6C0)
ANCHOR_PATTERN = bytes([
    0x3C, 0xA0, 0x04, 0xC1,  # lis r5, 0x04C1
    0xE8, 0x82, 0x83, 0xC0,  # ld  r4, -0x7C40(r2)   [TOC: format string, this is probably bad because this could change across revisions, a more comprehensive solution may be needed, tested on 4.92]
    0x7F, 0xE3, 0xFB, 0x78,  # mr  r3, r31           [buffer ptr]
    0x60, 0xA5, 0xA6, 0xC0,  # ori r5, r5, 0xA6C0    [r5 = 79800000]
])

# relative offsets from anchor to other patch sites (within build_clock_config_string)
# these are instruction level offsets backward from the anchor (0x8006EE0)
PATCH_OFFSETS = {
    'mr_r29_r3':      -0x48,  # 0x8006E98: mr r29, r3
    'mulld_r5_r29_r3': -0x3C,  # 0x8006EA4: mulld r5, r29, r3
    'mr_r5_r29':      -0x30,  # 0x8006EB0: mr r5, r29
}

# xpected original bytes @ each patch site, lets verify
EXPECTED_BYTES = {
    'mr_r29_r3':       bytes([0x7C, 0x7D, 0x1B, 0x78]),  # mr r29, r3
    'mulld_r5_r29_r3': bytes([0x7C, 0xBD, 0x19, 0xD2]),  # mulld r5, r29, r3
    'mr_r5_r29':       bytes([0x7F, 0xA5, 0xEB, 0x78]),  # mr r5, r29
}

# new bytes for each patch site
NEW_BYTES = {
    'mr_r29_r3':       bytes([0x7C, 0x7E, 0x1B, 0x78]),  # mr r30, r3
    'mulld_r5_r29_r3': bytes([0x7C, 0xBE, 0x19, 0xD2]),  # mulld r5, r30, r3
    'mr_r5_r29':       bytes([0x7F, 0xC5, 0xF3, 0x78]),  # mr r5, r30
}

# new bytes for the anchor site
NEW_ANCHOR = bytes([
    0x38, 0x00, 0x00, 0x05,  # li    r0, 5           [RefDiv = 5]
    0x7C, 0xBE, 0x03, 0x92,  # divdu r5, r30, r0     [tb_clk = ref_clk / 5]
    0xE8, 0x82, 0x83, 0xC0,  # ld    r4, -0x7C40(r2) [format string from TOC]
    0x7F, 0xE3, 0xFB, 0x78,  # mr    r3, r31         [buffer pointer]
])


def find_pattern(data: bytes, pattern: bytes) -> int:
    idx = data.find(pattern)
    if idx == -1:
        raise ValueError(f"Pattern not found in binary: {pattern.hex()}")
    # verify uniqueness
    second = data.find(pattern, idx + 1)
    if second != -1:
        raise ValueError(
            f"pattern found multiple times (at file offsets 0x{idx:X} and 0x{second:X}). "
            f"cant safely patch, pattern: {pattern.hex()}"
        )
    return idx


def apply_patch(data: bytearray, offset: int, expected: bytes, new: bytes, name: str):
    actual = bytes(data[offset:offset + len(expected)])
    if actual != expected:
        raise ValueError(
            f"verification failed for '{name}' at file offset 0x{offset:X}:\n"
            f"  expected: {expected.hex()}\n"
            f"  got:      {actual.hex()}\n"
            f"  the binary may be a different firmware version or already patched!"
        )
    data[offset:offset + len(new)] = new
    print(f"  [OK] {name} at file offset 0x{offset:X}")


def patch_lv0(input_path: str, output_path: str):
    print(f"Reading {input_path}...")
    with open(input_path, 'rb') as f:
        data = bytearray(f.read())

    print(f"  File size: {len(data)} bytes (0x{len(data):X})")

    print("\nsearching for hardcoded tb_clk=79800000 pattern...")
    anchor_offset = find_pattern(data, ANCHOR_PATTERN)
    print(f"  found at file offset 0x{anchor_offset:X}!")

    print("\napplying:")

    for name, rel_offset in PATCH_OFFSETS.items():
        patch_offset = anchor_offset + rel_offset
        apply_patch(data, patch_offset, EXPECTED_BYTES[name], NEW_BYTES[name], name)

    apply_patch(data, anchor_offset, ANCHOR_PATTERN, NEW_ANCHOR, "tb_clk_dynamic_compute")

    print(f"\nwrote patched binary to {output_path}...")
    with open(output_path, 'wb') as f:
        f.write(data)

    print(f"  written {len(data)} bytes")
    print("\n=== patch success! ===")

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <input_lv0.elf> [output_lv0.elf]")
        sys.exit(1)

    input_path = sys.argv[1]
    if not os.path.isfile(input_path):
        print(f"Error: File not found: {input_path}")
        sys.exit(1)

    if len(sys.argv) >= 3:
        output_path = sys.argv[2]
    else:
        base, ext = os.path.splitext(input_path)
        output_path = f"{base}_patched{ext}"

    try:
        patch_lv0(input_path, output_path)
    except ValueError as e:
        print(f"\nError: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"\nUnexpected error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
