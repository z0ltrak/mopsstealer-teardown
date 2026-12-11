#!/usr/bin/env python3 -I
"""
MopsStealer / TrojanPony — 3-layer payload decryptor

Extracts and decrypts the PE payload embedded in a MopsStealer Rust stub.
The stub appends encrypted data as a PE overlay with an EXPL metadata trailer.

Decryption pipeline:
  1. u32-LE decode (each payload byte stored as 4-byte little-endian u32)
  2. AES-256-GCM decrypt (BCrypt-compatible, nonce/tag from EXPL struct)
  3. PRNG XOR stream cipher (FNV-1a seeded, PCG-like PRNG)

Usage:
  python3 -I decrypt_payload.py <stub.exe> [--output-dir <dir>]

Requires: pip install cryptography
"""

import sys
import struct
import argparse
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    print("ERROR: pip install cryptography", file=sys.stderr)
    sys.exit(1)


# ── EXPL structure (0x9C bytes, version 4) ──────────────────────────
#
#  +0x00  magic       "EXPL"
#  +0x04  version     u32 LE (must be 4)
#  +0x08  pe_size     u32 LE   payload PE size after full decryption
#  +0x0C  overlay_off u32 LE   file offset where PE sections end (overlay start)
#  +0x10  extra_sz    u32 LE   extra data size in chunk1 after the PE bytes
#  +0x14  chunk2_off  u32 LE   file offset where chunk2 starts
#  +0x18  chunk2_u32  u32 LE   size of u32-encoded chunk2
#  +0x1C  chunk2_comp u32 LE   compacted chunk2 size (after u32 decode)
#  +0x20  prng_key    32 bytes PRNG XOR key (FNV-1a + PCG)
#  +0x44  aes_key     32 bytes AES-256-GCM key
#  +0x64  nonce1      12 bytes AES nonce for chunk1
#  +0x70  tag1        16 bytes AES-GCM tag for chunk1
#  +0x80  nonce2      12 bytes AES nonce for chunk2
#  +0x8C  tag2        16 bytes AES-GCM tag for chunk2

EXPL_SIZE = 0x9C
EXPL_MAGIC = b"EXPL"


def find_expl(data: bytes) -> dict:
    """Locate and parse the EXPL trailer at the end of the file."""
    trailer = data[-EXPL_SIZE:]
    if trailer[:4] != EXPL_MAGIC:
        raise ValueError(f"EXPL magic not found at file end (got {trailer[:4]!r})")

    version = struct.unpack_from("<I", trailer, 0x04)[0]
    if version != 4:
        raise ValueError(f"Unsupported EXPL version {version} (expected 4)")

    return {
        "version":     version,
        "pe_size":     struct.unpack_from("<I", trailer, 0x08)[0],
        "overlay_off": struct.unpack_from("<I", trailer, 0x0C)[0],
        "extra_sz":    struct.unpack_from("<I", trailer, 0x10)[0],
        "chunk2_off":  struct.unpack_from("<I", trailer, 0x14)[0],
        "chunk2_u32":  struct.unpack_from("<I", trailer, 0x18)[0],
        "chunk2_comp": struct.unpack_from("<I", trailer, 0x1C)[0],
        "prng_key":    trailer[0x20:0x40],  # note: at +0x20, which is offset 0x24 from EXPL base in some docs
        "aes_key":     trailer[0x44:0x64],
        "nonce1":      trailer[0x64:0x70],
        "tag1":        trailer[0x70:0x80],
        "nonce2":      trailer[0x80:0x8C],
        "tag2":        trailer[0x8C:0x9C],
    }


def u32_decode(data: bytes) -> bytes:
    """Extract byte 0 from each 4-byte LE group."""
    out = bytearray(len(data) // 4)
    for i in range(len(out)):
        out[i] = data[i * 4]
    return bytes(out)


def aes_gcm_decrypt(ciphertext: bytes, key: bytes, nonce: bytes, tag: bytes) -> bytes:
    """AES-256-GCM decryption (ciphertext || tag format for AESGCM)."""
    aesgcm = AESGCM(key)
    ct_with_tag = ciphertext + tag
    return aesgcm.decrypt(nonce, ct_with_tag, None)


def prng_xor_decrypt(data: bytes, key_32: bytes) -> bytes:
    """FNV-1a seeded, PCG-like PRNG XOR stream cipher."""
    data = bytearray(data)
    FNV_OFFSET = 0xCBF29CE484222325
    FNV_PRIME  = 0x100000001B3
    MASK64     = 0xFFFFFFFFFFFFFFFF
    PCG_MULT   = 0x5851F42D4C957F2D

    # Seed the state with FNV-1a over the 32-byte key
    state = FNV_OFFSET
    prev_state = state
    last_byte = 0
    for i in range(32):
        prev_state = state
        last_byte = key_32[i]
        state = (state ^ last_byte) & MASK64
        state = (state * FNV_PRIME) & MASK64

    # Edge case from the binary
    if prev_state == last_byte:
        state = 0xD6E8FEBDBC30C5A7

    # Generate keystream and XOR
    for i in range(len(data)):
        r10 = state
        r10 = (r10 >> 12) ^ state
        r10 &= MASK64
        rax = (r10 << 25) & MASK64
        rax = rax ^ r10
        rax &= MASK64
        r10_2 = (rax >> 27) ^ rax
        r10_2 &= MASK64

        output_byte = (rax >> 56) & 0xFF
        data[i] ^= output_byte

        r10_mult = (r10_2 * PCG_MULT) & MASK64
        state = (i + r10_mult + 1) & MASK64

    return bytes(data)


def decrypt_stub(filepath: str, output_dir: str = "."):
    """Full decryption pipeline for a MopsStealer stub."""
    path = Path(filepath)
    outdir = Path(output_dir)
    outdir.mkdir(parents=True, exist_ok=True)

    print(f"[*] Reading {path.name} ({path.stat().st_size:,} bytes)")
    raw = path.read_bytes()

    # Parse EXPL
    expl = find_expl(raw)
    print(f"[+] EXPL v{expl['version']} found")
    print(f"    PE payload size:  {expl['pe_size']:,} bytes")
    print(f"    Overlay offset:   0x{expl['overlay_off']:X}")
    print(f"    Chunk2 offset:    0x{expl['chunk2_off']:X}")
    print(f"    AES key:          {expl['aes_key'].hex()}")
    print(f"    PRNG key:         {expl['prng_key'].hex()}")

    # ── Chunk 2: PE payload ──────────────────────────────────────
    print(f"\n[*] Decrypting chunk2 (PE payload)...")

    chunk2_raw = raw[expl["chunk2_off"] : expl["chunk2_off"] + expl["chunk2_u32"]]
    print(f"    u32-encoded size: {len(chunk2_raw):,} bytes")

    # Step 1: u32 decode
    chunk2_decoded = u32_decode(chunk2_raw)
    print(f"    After u32 decode: {len(chunk2_decoded):,} bytes")

    # Step 2: AES-256-GCM
    chunk2_aes = aes_gcm_decrypt(chunk2_decoded, expl["aes_key"], expl["nonce2"], expl["tag2"])
    print(f"    After AES-GCM:    {len(chunk2_aes):,} bytes")

    # Step 3: PRNG XOR
    chunk2_final = prng_xor_decrypt(chunk2_aes, expl["prng_key"])
    print(f"    After PRNG XOR:   {len(chunk2_final):,} bytes")

    # Validate PE header
    if chunk2_final[:2] == b"MZ":
        print(f"[+] Valid PE header detected (MZ)")
    elif chunk2_final[:4] == b"BNDL":
        print(f"[+] BNDL container detected — PE is inside the bundle")
    else:
        print(f"[!] Warning: unexpected magic {chunk2_final[:4].hex()} (expected MZ or BNDL)")

    # Extract PE from BNDL if needed
    pe_data = chunk2_final
    if chunk2_final[:4] == b"BNDL":
        # Search for MZ header inside BNDL
        mz_off = chunk2_final.find(b"MZ")
        if mz_off >= 0:
            pe_data = chunk2_final[mz_off:]
            print(f"    PE found at BNDL offset 0x{mz_off:X}")

    out_pe = outdir / "payload_pe.exe"
    out_pe.write_bytes(pe_data[:expl["pe_size"]])
    print(f"[+] Payload PE saved: {out_pe} ({expl['pe_size']:,} bytes)")

    # ── Chunk 1: config/extra data ───────────────────────────────
    if expl["extra_sz"] > 0:
        print(f"\n[*] Decrypting chunk1 (config/extra data)...")
        chunk1_size = expl["pe_size"] + expl["extra_sz"]
        chunk1_raw = raw[expl["overlay_off"] : expl["overlay_off"] + chunk1_size * 4]

        chunk1_decoded = u32_decode(chunk1_raw)
        chunk1_aes = aes_gcm_decrypt(chunk1_decoded, expl["aes_key"], expl["nonce1"], expl["tag1"])
        chunk1_final = prng_xor_decrypt(chunk1_aes, expl["prng_key"])

        out_config = outdir / "extra_config.bin"
        extra = chunk1_final[expl["pe_size"]:]
        out_config.write_bytes(extra)
        print(f"[+] Extra config saved: {out_config} ({len(extra):,} bytes)")

    print(f"\n[✓] Decryption complete")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="MopsStealer 3-layer payload decryptor")
    parser.add_argument("stub", help="Path to the MopsStealer stub EXE")
    parser.add_argument("--output-dir", "-o", default=".", help="Output directory")
    args = parser.parse_args()
    decrypt_stub(args.stub, args.output_dir)
