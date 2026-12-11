#!/usr/bin/env python3 -I
"""
MopsStealer / TrojanPony — .strenc string decryptor

Decrypts strings from the payload PE's .strenc section.
Two encoding types:
  - ASCII:    24-byte blocks (4 len + 4 index + 16 ciphertext)
  - UTF-16LE: variable-length (extracted from references in code)

Decryption formula per byte:
  key_byte = ((index * 13) + 205) & 0xFF
  shift    = (index % 7) + 1
  plain    = ROR8(cipher, shift) ^ key_byte

Usage:
  python3 -I decrypt_strings.py <payload_pe.exe>
"""

import sys
import struct
from pathlib import Path


def ror8(val: int, shift: int) -> int:
    """8-bit rotate right."""
    shift = shift & 7
    return ((val >> shift) | (val << (8 - shift))) & 0xFF


def decrypt_strenc(data: bytes, start_index: int = 0) -> bytes:
    """Decrypt a byte sequence using the .strenc formula."""
    result = bytearray(len(data))
    for i in range(len(data)):
        idx = start_index + i
        key_byte = ((idx * 13) + 205) & 0xFF
        shift = (idx % 7) + 1
        result[i] = ror8(data[i], shift) ^ key_byte
    return bytes(result)


def find_section(pe_data: bytes, name: bytes) -> tuple:
    """Find a PE section by name. Returns (file_offset, virtual_size, raw_size)."""
    # PE signature offset
    pe_off = struct.unpack_from("<I", pe_data, 0x3C)[0]
    if pe_data[pe_off:pe_off+4] != b"PE\x00\x00":
        raise ValueError("Not a valid PE file")

    num_sections = struct.unpack_from("<H", pe_data, pe_off + 6)[0]
    opt_hdr_size = struct.unpack_from("<H", pe_data, pe_off + 20)[0]
    section_start = pe_off + 24 + opt_hdr_size

    for i in range(num_sections):
        off = section_start + i * 40
        sec_name = pe_data[off:off+8].rstrip(b"\x00")
        virt_size = struct.unpack_from("<I", pe_data, off + 8)[0]
        raw_size = struct.unpack_from("<I", pe_data, off + 16)[0]
        raw_ptr = struct.unpack_from("<I", pe_data, off + 20)[0]
        if sec_name == name:
            return (raw_ptr, virt_size, raw_size)

    return None


def extract_ascii_strings(strenc_data: bytes) -> list:
    """Extract 24-byte block ASCII encrypted strings."""
    results = []
    offset = 0
    while offset + 24 <= len(strenc_data):
        length = struct.unpack_from("<I", strenc_data, offset)[0]
        index = struct.unpack_from("<I", strenc_data, offset + 4)[0]
        cipher = strenc_data[offset + 8 : offset + 8 + min(length, 16)]

        if length == 0 or length > 16:
            offset += 24
            continue

        plain = decrypt_strenc(cipher[:length], index)
        try:
            text = plain.decode("ascii", errors="strict")
            results.append({
                "offset": offset,
                "index": index,
                "length": length,
                "text": text,
                "encoding": "ascii"
            })
        except (UnicodeDecodeError, ValueError):
            pass

        offset += 24

    return results


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <payload_pe.exe>")
        sys.exit(1)

    path = Path(sys.argv[1])
    pe_data = path.read_bytes()
    print(f"[*] Loaded {path.name} ({len(pe_data):,} bytes)")

    section = find_section(pe_data, b".strenc")
    if section is None:
        print("[!] No .strenc section found")
        sys.exit(1)

    raw_ptr, virt_size, raw_size = section
    print(f"[+] .strenc section at file offset 0x{raw_ptr:X}, size {raw_size:,} bytes")

    strenc_data = pe_data[raw_ptr : raw_ptr + raw_size]

    # Extract block-based ASCII strings
    strings = extract_ascii_strings(strenc_data)
    print(f"[+] Decrypted {len(strings)} ASCII block strings")

    # Print results
    for s in strings:
        print(f"    [{s['offset']:06X}] idx={s['index']:4d} len={s['length']:2d}  \"{s['text']}\"")

    # Also dump to JSON
    import json
    out_path = path.parent / "decrypted_strings.json"
    with open(out_path, "w") as f:
        json.dump(strings, f, indent=2)
    print(f"\n[+] Full string map saved to {out_path}")


if __name__ == "__main__":
    main()
