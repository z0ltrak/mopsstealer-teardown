# Tools

## decrypt_payload.py

Full 3-layer decryption pipeline for MopsStealer stubs. Extracts the encrypted PE payload from the Rust stub's overlay.

### Decryption pipeline

1. Parse the EXPL metadata trailer (last 0x9C bytes of file)
2. u32-LE decode (each payload byte stored as 4-byte `u32`)
3. AES-256-GCM decrypt (key, nonce, tag from EXPL struct)
4. PRNG XOR stream cipher (FNV-1a + PCG-like, keyed from EXPL)

### Usage

```bash
pip install cryptography
python3 -I decrypt_payload.py RobRun-HK.exe --output-dir output/
```

Outputs:
- `payload_pe.exe` — the decrypted inner PE
- `extra_config.bin` — additional config data (if present)

## decrypt_strings.py

Decrypts strings from the payload PE's `.strenc` section.

### Algorithm

Each byte is decrypted with:
```
key_byte = ((index * 13) + 205) & 0xFF
shift    = (index % 7) + 1
plaintext_byte = ROR8(ciphertext_byte, shift) ^ key_byte
```

Two encoding types exist in the payload:
- **ASCII**: 24-byte blocks (4-byte length + 4-byte start index + 16-byte ciphertext)
- **UTF-16LE**: variable-length, extracted from code references; decrypt the low bytes

### Usage

```bash
python3 -I decrypt_strings.py payload_pe.exe
```

Outputs `decrypted_strings.json` with all resolved strings.
