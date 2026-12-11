# Breaking MopsStealer's Triple-Layered Encryption

*Reversing a Rust-compiled loader, three layers of custom crypto, and tracking 3,500+ trojanized GitHub repos*

---

## How it started

I was scrolling through GitHub when a repo caught my eye. It was supposedly a game hack tool, nothing unusual in the sea of sketchy repos that plague the platform. But the structure was off. The README had that generic vibe, the commit history looked manufactured, and there was a password-protected archive pointing to a GitHub Pages download site.

The file inside was `RobRun-HK.exe`. A 6.1 MB PE32+ binary with a Rust compiler fingerprint, a PE overlay six times the size of the actual executable code, and imports that read like a process hollowing recipe. Time to dig in.

## First impressions: the stub

Running `file` and checking the PE headers immediately told me this was a Rust-compiled x86-64 Windows GUI application. Compile timestamp: November 18, 2026. PDB path: `pe_stub.pdb`. Not hiding much about its purpose.

The import table was the first red flag. Right there in `kernel32.dll`:

```
CreateProcessW
ReadProcessMemory
VirtualAllocEx
WriteProcessMemory
GetThreadContext
SetThreadContext
ResumeThread
```

That's the classic RunPE / process hollowing chain. Create a process suspended, unmap its image, write your payload in, fix the thread context, resume. Textbook.

But the real question wasn't *what* it did with the payload. It was *where's the payload and how is it encrypted?*

## Finding the EXPL structure

The PE sections end at offset `0x39E00`, just 237 KB of a 6.1 MB file. That leaves about 6 MB of overlay data. No section references it. The entry point code reads it directly by seeking from the end of the file.

I spent a while looking for magic bytes in the overlay. Eventually I found it: the last `0x9C` bytes (156 bytes) of the entire file contain a metadata structure starting with the magic `"EXPL"` and a version field set to `4`.

This tiny trailer holds everything: payload sizes, file offsets for two encrypted chunks, a 32-byte AES key, a 32-byte PRNG seed, two nonces, and two authentication tags. It's a compact, versioned format, clearly designed by someone who's iterated on this.

## Layer 1: u32-LE encoding, size inflation as obfuscation

The first surprise was the encoding scheme. Each byte of the actual payload is stored as a 4-byte little-endian u32 in the overlay. Only byte 0 matters; bytes 1-3 are padding.

This means a 727 KB payload becomes ~2.9 MB of overlay data. It's a simple trick, but effective: entropy analysis on the raw overlay gives misleading results because the padding bytes mask the underlying ciphertext's statistical properties.

The decode is trivial once you spot it:

```python
decoded = bytearray(len(data) // 4)
for i in range(len(decoded)):
    decoded[i] = data[i * 4]
```

The Rust code uses a `Vec<u8>` to `Vec<u32>` cast, which is a natural Rust idiom. It's the kind of thing you'd miss if you weren't familiar with how Rust handles byte-to-word conversions.

## Layer 2: AES-256-GCM via BCrypt

After u32 decoding, the data hits AES-256-GCM, implemented through the Windows BCrypt API. The stub loads `bcrypt.dll` dynamically, with the library name stored as a reversed stack string (`"lld.tpyrcb"`).

The key, nonce, and authentication tag all come from the EXPL struct. The BCrypt call chain is straightforward:

```
BCryptOpenAlgorithmProvider -> "AES" + GCM mode
BCryptGenerateSymmetricKey  -> 32-byte key
BCryptDecrypt               -> nonce + tag + ciphertext
```

Here's where I burned some time: I initially used the wrong nonce/tag pair for chunk 2. The EXPL struct has two sets (Nonce1/Tag1 and Nonce2/Tag2) and the stub uses Nonce2/Tag2 for chunk 2 (the primary payload path). The RBP-relative addressing in the binary had me off by an offset because `rbp = rsi + 0x10`, which shifts all the field references.

AES-GCM decryption succeeded... but the output was still pure noise. Entropy: ~8.0 bits/byte. No PE header. No recognizable structure. That meant another layer.

## Layer 3: the custom PRNG XOR cipher

This was the layer that took the most work. After `BCryptDecrypt` returns, the stub passes the decrypted buffer through a function at RVA `0x219D`. Disassembling it revealed a custom stream cipher built from two well-known primitives:

1. **FNV-1a** hash (the constant `0xCBF29CE484222325` is unmistakable) processes the 32-byte PRNG seed to initialize state
2. A **PCG-like PRNG** (multiplier `0x5851F42D4C957F2D`) generates the keystream

Each byte is XORed with the top byte of an intermediate value derived from bit-shifting and mixing operations. The state update feeds the loop counter back into the PRNG, so the sequence is position-dependent.

Implementing this in Python required tracking 64-bit unsigned arithmetic carefully. Python's arbitrary-precision integers don't overflow the way x86 registers do, so every intermediate needs `& 0xFFFFFFFFFFFFFFFF`.

After PRNG decryption, chunk 2 starts with `"BNDL"` (Bundle), and inside that, finally, a valid PE with the `"MZ"` header.

## The payload: 727 KB of evil

The decrypted payload is a PE32+ x86-64 binary with 10 sections, including a `.strenc` section for encrypted strings. The import table is completely empty. Every single API call is resolved dynamically at runtime.

It impersonates `taskhostw.exe` with fake version info claiming to be "Performance Monitor Agent". Clean enough to pass a quick visual check on a process list.

### Decrypting .strenc strings

The string encryption uses a linear formula combined with byte rotation:

```
key_byte = ((index * 13) + 205) & 0xFF
shift = (index % 7) + 1
plaintext[i] = ROR8(ciphertext[i], shift) XOR key_byte
```

I found 205 decrypt call sites and cracked them all. The decrypted strings painted the complete picture:

- **C2**: `mopsteam.cc` (primary), 64 DuckDNS domains as fallbacks
- **Persistence**: `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe`
- **Anti-analysis**: CPUID hypervisor bit checks, GPU name checks for VBox/VMware/QEMU/Parallels/Xen, driver enumeration
- **AMSI bypass**: loads `amsi.dll`, targets `AmsiOpenSession`
- **Anti-kill**: `RtlSetProcessIsCritical`, killing the process causes a BSOD
- **UAC bypass**: COM Elevation Moniker with CLSID `{3E5FC7F9-9A51-4367-9063-A120244FBEC7}`
- **Campaign ID**: `8894987090`

There's a subtle detail with the strings: some are encoded in ASCII (24-byte blocks) and others in UTF-16LE (variable-length). The UTF-16LE ones had me stuck briefly. The decryption formula applies to the low byte of each character pair, and you have to strip the interleaved null bytes first.

## The bigger picture: 3,500+ trojanized repos

One sample is a data point. I wanted the full picture.

Searching for the campaign name and infrastructure led me to research published by Socket (December 7, 2026) and AIR Security (November 26, 2026). What they found was industrial-scale:

- 3,560+ malicious repositories across 350+ GitHub accounts
- 220 lure families: game mods, cracked software, AI tools, crypto bots, emulators
- ~95% deployed in a 22-hour window on November 24-25
- One script created 162 forks in a single minute
- Accounts were batch-registered June-September, left dormant ~2 months, then activated simultaneously
- 20 legitimate repos hijacked using a stolen developer token (including one with 3,300 stars)
- 414 malicious Claude Code skills on ClawHub
- 1.7 million downloads of trojanized skills on the skills.sh marketplace

Every lure archive Socket downloaded contained the same installer. The distribution was automated, the payload was uniform, the infrastructure rotated across at least four C2 domains.

And the target list? Browser credentials, 59 desktop crypto wallets, 85 browser wallet extensions, gaming accounts, developer tokens, VPN configs, and `.claude`, `.codex`, and `.gemini` folders. AI coding tools are now on the infostealer menu.

## Lessons learned

**On the crypto**: Triple-layered encryption sounds impressive, but each layer individually is well-understood. The u32 encoding is obfuscation, not encryption. AES-GCM is standard. The PRNG XOR uses public constants. The strength isn't in any single layer, it's in the combination, which forces an analyst to correctly reverse all three before seeing the payload. Getting one nonce wrong means the whole chain fails silently.

**On the analysis**: The hardest part wasn't any one technique, it was the error-stacking. When your AES output looks wrong, you don't immediately know if it's the wrong key, wrong nonce, wrong chunk, wrong ciphertext range, or a missing layer. I burned a lot of time chasing the wrong nonce/tag pair for chunk 2 before realizing the binary's addressing was offset by `0x10`.

**On the campaign**: This isn't a hobby project. Batch-registered accounts, automated forking at 162 repos/minute, coordinated 22-hour deployment, C2 domain rotation, skill marketplace poisoning, stolen developer tokens: this is organized infrastructure. The fact that GitHub has only managed to remove 112 repos and 150 accounts while thousands remain active shows the scale of the problem.

**On AI tool targeting**: The inclusion of `.claude`, `.codex`, and `.gemini` in the steal list is a signal. As AI coding assistants become standard developer tools, their local configs become high-value targets: API keys, conversation history, project context. This will get worse.

## Tools used

- **Ghidra**: primary disassembler/decompiler for the Rust stub
- **Python** (pycryptodome, pefile, capstone): decryption scripts, PE parsing, disassembly
- **CyberChef**: quick data transformations
- **Custom scripts**: `.strenc` decryptor, PRNG XOR implementation

The full decryption scripts, YARA rules, Sigma detection rules, and IOCs are in the companion repository.

---

*All analysis was conducted on isolated lab samples for educational and defensive research purposes.*
