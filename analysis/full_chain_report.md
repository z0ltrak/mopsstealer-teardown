# MopsStealer (TrojanPony): Full-Chain Analysis Report

**Analyst**: z0ltrak  
**Date**: December 2026  
**Classification**: Educational / malware analysis research  
**Campaign**: TrojanPony (MopsStealer / RedHive Stealer)  
**Sample**: `RobRun-HK.exe` from trojanized GitHub repository

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Kill Chain Overview](#2-kill-chain-overview)
3. [Stage 0: Distribution via Trojanized GitHub Repositories](#3-stage-0-distribution-via-trojanized-github-repositories)
4. [Stage 1: Rust Stub, PE Overlay, and Process Hollowing](#4-stage-1-rust-stub-pe-overlay-and-process-hollowing)
5. [Stage 2: EXPL Metadata and Crypto Parameters](#5-stage-2-expl-metadata-and-crypto-parameters)
6. [Stage 3: 3-Layer Decryption Pipeline](#6-stage-3-3-layer-decryption-pipeline)
7. [Stage 4: Payload PE, Anti-Analysis, and String Encryption](#7-stage-4-payload-pe-anti-analysis-and-string-encryption)
8. [Stage 5: C2 Communication and Protocol](#8-stage-5-c2-communication-and-protocol)
9. [Stage 6: Persistence and Privilege Escalation](#9-stage-6-persistence-and-privilege-escalation)
10. [Stage 7: Stealer Modules and Targets](#10-stage-7-stealer-modules-and-targets)
11. [Campaign Scale: 3,500+ Trojanized Repositories](#11-campaign-scale-3500-trojanized-repositories)
12. [Decryption Methodology](#12-decryption-methodology)
13. [Indicators of Compromise (IOCs)](#13-indicators-of-compromise-iocs)
14. [MITRE ATT&CK Mapping](#14-mitre-attck-mapping)
15. [C2 Infrastructure Timeline](#15-c2-infrastructure-timeline)
16. [Conclusions](#16-conclusions)

---

## 1. Executive Summary

This report documents the complete reverse engineering of a MopsStealer (also called RedHive Stealer) sample recovered from a trojanized GitHub repository. The sample belongs to the TrojanPony campaign, which at its peak operated over 3,560 malicious GitHub repositories across 350+ accounts.

It's a modular infostealer targeting developer environments, browser credentials, cryptocurrency wallets, gaming accounts, and AI coding tool configurations.

Key capabilities:

- 3-layer encrypted payload (u32 encoding, AES-256-GCM, PRNG XOR stream cipher)
- Process hollowing (self-hollow / RunPE) for payload injection
- DLL sideloading via renamed Notepad++ updater (`GUP.exe` + malicious `libcurl.dll`)
- WebSocket-based C2 with 64 DuckDNS fallback domains
- VM detection (CPUID, GPU, driver enumeration)
- AMSI bypass and Windows Defender exclusion
- COM Elevation Moniker for UAC bypass
- Anti-kill via `RtlSetProcessIsCritical`
- Process injection via `NtAllocateVirtualMemory` + `NtWriteVirtualMemory` + `NtCreateThreadEx`
- Targets `.claude`, `.codex`, `.gemini` folders (AI coding tools)

Attack flow:

```
Trojanized GitHub repo (fake game mod / AI tool / crack)
  └─ Password-protected ZIP download
      └─ RobRun-HK.exe (Rust stub, 6.1 MB)
          └─ PE overlay: 6 MB encrypted payload
              └─ u32 decode -> AES-256-GCM -> PRNG XOR
                  └─ Payload PE (727 KB, .strenc encrypted strings)
                      ├─ VM/sandbox detection
                      ├─ Defender exclusion + AMSI bypass
                      ├─ UAC bypass (COM Elevation Moniker)
                      ├─ DLL sideloading persistence (GUP.exe + libcurl.dll)
                      ├─ Task Scheduler persistence
                      ├─ WebSocket C2 (mopsteam.cc, 64x .duckdns.org)
                      └─ Stealer plugin download from C2
```

---

## 2. Kill Chain Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                   DISTRIBUTION LAYER                            │
│  3,560+ GitHub repos -> fake game mods, AI tools, cracks       │
│  Password-protected ZIP -> Rust stub EXE                       │
└─────────────────────┬───────────────────────────────────────────┘
                      │
┌─────────────────────▼───────────────────────────────────────────┐
│                 STAGE 1: RUST STUB                              │
│  PE32+ x86-64, Rust-compiled (hashbrown 0.17.1)                │
│  Reads PE overlay -> EXPL trailer -> crypto parameters          │
└─────────────────────┬───────────────────────────────────────────┘
                      │
┌─────────────────────▼───────────────────────────────────────────┐
│            STAGE 2: 3-LAYER DECRYPTION                          │
│  u32-LE decode -> AES-256-GCM -> PRNG XOR stream cipher        │
│  Keys/nonces/tags from EXPL metadata struct                     │
└─────────────────────┬───────────────────────────────────────────┘
                      │
┌─────────────────────▼───────────────────────────────────────────┐
│          STAGE 3: PROCESS HOLLOWING (RunPE)                     │
│  CreateProcessW (SUSPENDED) -> hollow -> inject PE -> Resume    │
└─────────────────────┬───────────────────────────────────────────┘
                      │
┌─────────────────────▼───────────────────────────────────────────┐
│            STAGE 4: PAYLOAD EXECUTION                           │
│  .strenc string decryption, anti-analysis, Defender evasion     │
│  UAC bypass, persistence install, C2 connection                 │
└───────┬──────────┬──────────┬──────────┬────────────────────────┘
        │          │          │          │
   ┌────▼────┐ ┌──▼───┐ ┌───▼───┐ ┌───▼────────┐
   │Anti-VM  │ │Persis│ │  C2   │ │  Stealer   │
   │+Sandbox │ │tence │ │WebSock│ │  Plugins   │
   │+AMSI    │ │DLL   │ │et     │ │  (from C2) │
   │bypass   │ │side- │ │Duck   │ │            │
   │         │ │load  │ │DNS    │ │            │
   └─────────┘ └──────┘ └───────┘ └────────────┘
```

### Encryption Map

| Layer | Algorithm | Key source |
|-------|-----------|------------|
| Layer 1 | u32-LE encoding | N/A (each byte stored as 4-byte u32) |
| Layer 2 | AES-256-GCM | EXPL struct offset 0x44 (32-byte key) |
| Layer 3 | PRNG XOR (FNV-1a + PCG) | EXPL struct offset 0x20 (32-byte seed) |

---

## 3. Stage 0: Distribution via Trojanized GitHub Repositories

### Attack vector

The sample was recovered from a GitHub repository distributing fake software. TrojanPony uses trojanized repos as its main distribution vector, with lures across several categories:

| Lure category | Examples |
|---------------|----------|
| Game cheats/mods | `cs2-cheat-external-esp-triggerbot`, `fortnite-hwid-spoofer`, Roblox scripts |
| Cracked software | `adobe-acrobat-pro-2026`, `fl-studio-2026-serum` |
| AI tools | `rightform`, `studsmith`, `PromptReel` |
| Crypto bots | `polymarket-trading-bot`, `shuriken-solana-sniper-bot` |
| Emulators | Various game console emulators |
| Claude Code skills | `ponytail-improved`, `andrej-karpathy-skills`, `agents-council` |

### Scale

Socket Threat Research identified at least 3,560 malicious repositories across 350+ accounts and 220 lure families. About 95% appeared in a 22-hour window on November 24-25, 2026. On top of that, 20 legitimate repositories were hijacked using a stolen developer token, including `Akagi201/learning-cmake` (3,300 stars).

The campaign also spread through fake skill marketplaces: 414 malicious skills on ClawHub and 1.7 million combined downloads of trojanized skills on the skills.sh (Vercel) marketplace.

### Delivery mechanism

Each repository links to a GitHub Pages site built from a single template. The page leads to a password-protected ZIP archive containing the Rust stub executable. The password is listed on the page, so automated scanners can't easily extract the payload.

---

## 4. Stage 1: Rust Stub, PE Overlay, and Process Hollowing

### Stub identification

| Property | Value |
|----------|-------|
| File | `RobRun-HK.exe` |
| SHA-256 | `e48a1031c76f840907f8eb9a5d2f83d29daab854ee23b673bb63f6a05c309216` |
| MD5 | `1fa2a948b285fdea46dc3bdd7d8d03f0` |
| Size | 6,437,020 bytes (6.1 MB) |
| Format | PE32+ x86-64, Windows GUI subsystem |
| Compiler | Rust (hashbrown 0.17.1 crate detected) |
| Compile time | 2026-11-18 18:41:12 UTC |
| PDB | `pe_stub.pdb` |
| Original filename | `Client.exe` |
| Product name | `Local Application` |

### PE structure

| Section | Virtual size | Raw size | Entropy |
|---------|-------------|----------|---------|
| `.text` | 0x2AC20 | 0x2AE00 | 6.38 |
| `.rdata` | 0x8A44 | 0x8C00 | 5.85 |
| `.data` | 0x1050 | 0x200 | 1.44 |
| `.pdata` | 0x1680 | 0x1800 | 5.45 |
| `.rsrc` | 0x3F8 | 0x400 | 4.24 |
| `.reloc` | 0x228 | 0x400 | 4.11 |

PE sections end at file offset `0x39E00` (237,056 bytes). The remaining 6,199,964 bytes are overlay data containing the encrypted payload.

### Critical imports (RunPE chain)

```
kernel32.dll:
  CreateProcessW        - create suspended process for hollowing
  ReadProcessMemory     - read target process memory
  VirtualAllocEx        - allocate memory in target
  WriteProcessMemory    - write payload into allocated memory
  GetThreadContext      - get thread register state (EIP/RIP)
  SetThreadContext      - redirect execution to injected PE
  ResumeThread          - resume execution of hollowed process
```

### Stack string obfuscation

The stub uses reversed stack strings for sensitive values. Example:

```
"lld.tpyrcb" -> reversed -> "bcrypt.dll"
```

Dynamic API resolution via `LoadLibraryA` + `GetProcAddress` loads `bcrypt.dll` at runtime for AES-256-GCM decryption through the Windows BCrypt API (`BCryptOpenAlgorithmProvider`, `BCryptGenerateSymmetricKey`, `BCryptDecrypt`).

---

## 5. Stage 2: EXPL Metadata and Crypto Parameters

### EXPL structure

The EXPL metadata struct sits in the last 0x9C bytes (156 bytes) of the file, at file offset `0x623800`. It holds all the cryptographic parameters needed to decrypt the payload.

```
Offset  Size  Field           Value (this sample)
------  ----  --------------  ------------------------------------------
+0x00   4     Magic           "EXPL"
+0x04   4     Version         4
+0x08   4     PE size         727,040
+0x0C   4     Overlay offset  237,056 (0x39E00)
+0x10   4     Extra data size 95,832
+0x14   4     Chunk2 offset   0x35D760
+0x18   4     Chunk2 u32 size 0x2C60A0
+0x1C   4     Chunk2 compact  727,080
+0x20   32    PRNG key        bd27aa38b85e4d6d1a201417e387dba2...
+0x44   32    AES-256 key     865373838e3626161d0cdd8649a0603a...
+0x64   12    Nonce (chunk1)  20e1520c935f32fd01cf15a7
+0x70   16    Tag (chunk1)    9baef79147e30188d0a61e5f8d422f08
+0x80   12    Nonce (chunk2)  569a78a4634488dc9aae4ddc
+0x8C   16    Tag (chunk2)    3b39fbdc68d90d3044169cc30f768a54
```

### How the stub reads EXPL

The entry point code at RVA `0x2B210` follows this sequence:

1. Open self (`GetModuleFileName` then `CreateFileW`)
2. Seek to end of file minus `0x9C`
3. Read EXPL struct
4. Validate magic (`"EXPL"`) and version (`4`)
5. Extract all crypto parameters
6. Read overlay chunks using offsets from EXPL

### Two encrypted chunks

| Chunk | File offset | Contains | Nonce/Tag |
|-------|-------------|----------|-----------|
| Chunk 1 | `0x39E00` | PE payload + extra config data | Nonce1 / Tag1 |
| Chunk 2 | `0x35D760` | PE payload (alternative encoding) | Nonce2 / Tag2 |

Both chunks contain the same PE payload through different encoding paths. Chunk 2 is the primary payload extraction path in this sample.

---

## 6. Stage 3: 3-Layer Decryption Pipeline

### Layer 1: u32-LE Decoding

Each byte of the actual payload is stored as a 4-byte little-endian `u32` in the overlay. Only byte 0 of each group is the payload byte; bytes 1-3 are padding/junk.

```python
def u32_decode(data):
    out = bytearray(len(data) // 4)
    for i in range(len(out)):
        out[i] = data[i * 4]
    return bytes(out)
```

This inflates the payload 4x in size, which messes up entropy analysis on the raw overlay. A 727 KB payload becomes 2.9 MB of overlay data.

### Layer 2: AES-256-GCM

After u32 decoding, the data goes through AES-256-GCM via the BCrypt API:

| Parameter | Source | Value |
|-----------|--------|-------|
| Algorithm | AES-256-GCM | |
| Key | EXPL + 0x44 | `865373838e3626161d0cdd8649a0603a598d581fa7ec9e8028486c31420c5b18` |
| Nonce | EXPL + 0x80 (chunk2) | `569a78a4634488dc9aae4ddc` |
| Tag | EXPL + 0x8C (chunk2) | `3b39fbdc68d90d3044169cc30f768a54` |

BCrypt API calls, resolved dynamically from `bcrypt.dll`:

```
BCryptOpenAlgorithmProvider -> "AES" + BCRYPT_CHAIN_MODE_GCM
BCryptGenerateSymmetricKey  -> 32-byte key from EXPL
BCryptDecrypt               -> nonce + tag + ciphertext
```

### Layer 3: PRNG XOR Stream Cipher

After AES-GCM, the decrypted data still has near-maximum entropy (~8.0 bits/byte). There's a second decryption layer using a custom PRNG-based XOR stream cipher.

The PRNG is built from FNV-1a hash seeded with the 32-byte key, feeding a PCG-like state machine.

```python
def prng_xor_decrypt(data, key_32):
    data = bytearray(data)
    FNV_OFFSET = 0xCBF29CE484222325
    FNV_PRIME  = 0x100000001B3
    MASK64     = 0xFFFFFFFFFFFFFFFF
    PCG_MULT   = 0x5851F42D4C957F2D

    # FNV-1a seed
    state = FNV_OFFSET
    prev_state = state
    last_byte = 0
    for i in range(32):
        prev_state = state
        last_byte = key_32[i]
        state = (state ^ last_byte) & MASK64
        state = (state * FNV_PRIME) & MASK64

    if prev_state == last_byte:
        state = 0xD6E8FEBDBC30C5A7

    # PCG-like keystream generation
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
```

After PRNG decryption, chunk2 starts with the magic bytes `"BNDL"` (Bundle container), and the PE payload with `"MZ"` header is inside.

---

## 7. Stage 4: Payload PE, Anti-Analysis, and String Encryption

### Payload identification

| Property | Value |
|----------|-------|
| SHA-256 | `4faac2f71572f7c8af7838c1dcd327ecd870cc1d1385adfca3f50d72dc246256` |
| MD5 | `5fe5ba93c810a232d422c26098d0f812` |
| Size | 727,040 bytes |
| Format | PE32+ x86-64, Windows GUI |
| Sections | 10 (including `.strenc` and `.00cfg`) |
| Import table | Empty (all imports resolved dynamically) |
| Version info | Fake, impersonates `taskhostw.exe` / "Performance Monitor Agent" |

### .strenc String Encryption

The payload uses a `.strenc` PE section containing encrypted strings. 205 decrypt call sites were identified and all were successfully decrypted.

Decryption algorithm:

```python
def ror8(val, shift):
    shift = shift & 7
    return ((val >> shift) | (val << (8 - shift))) & 0xFF

def decrypt_strenc(data, start_index=0):
    result = bytearray(len(data))
    for i in range(len(data)):
        idx = start_index + i
        key_byte = ((idx * 13) + 205) & 0xFF
        shift = (idx % 7) + 1
        result[i] = ror8(data[i], shift) ^ key_byte
    return bytes(result)
```

Two encoding types:
- ASCII: 24-byte blocks (4-byte length + 4-byte start index + 16-byte ciphertext)
- UTF-16LE: variable-length, each character stored as 2 bytes; decrypt the low byte of each pair

### Anti-Analysis Techniques

#### VM Detection

| Check | Method |
|-------|--------|
| CPUID hypervisor bit | `cpuid` leaf 1, ECX bit 31 |
| GPU name | Checks for VBox/VMware/QEMU/Parallels/Xen in GPU description |
| Driver enumeration | Looks for VBox/VMware guest drivers |
| CPU brand string | Filters known hypervisor CPU brand strings |
| Process count | Low process count = likely sandbox |

#### AMSI Bypass

```
Decrypted strings:
  "amsi.dll"
  "AmsiOpenSession"
```

The payload checks for AMSI and attempts to neutralize it.

#### Windows Defender Exclusion

```
powershell -Command "Add-MpPreference -ExclusionPath 'C:\ProgramData\Windows\Microsoft'"
```

Adds the persistence directory to Defender's exclusion list before dropping files.

#### WMI Antivirus Detection

Queries `SELECT * FROM AntiVirusProduct` via WMI to enumerate installed security products.

#### Anti-Kill

```
RtlSetProcessIsCritical
```

Marks the process as critical. Terminating it causes a BSOD, which discourages analysts from just killing it.

---

## 8. Stage 5: C2 Communication and Protocol

### WebSocket Protocol

The payload communicates with its C2 server via WebSocket on TCP ports 406 and 408.

Hardcoded WebSocket nonce: `dGhlIHNhbXBsZSBub25jZQ==` (base64 of "the sample nonce")

### C2 Domains

Primary: `mopsteam.cc`

Fallback: 64 DuckDNS dynamic DNS domains with the suffix `.duckdns.org`. DuckDNS provides free dynamic DNS, so rotating infrastructure is trivial.

### Protocol Messages

| Message | Direction | Purpose |
|---------|-----------|---------|
| `ready` | Client -> C2 | Initial connection established |
| `version` | Client -> C2 | Report client version (`1.0.0`) |
| `ping` / `pong` | Bidirectional | Keepalive |
| `getinfo` | C2 -> Client | Request system information |
| `task` | C2 -> Client | Deliver stealer module or command |

### Campaign Identifier

```
Campaign ID: 8894987090
```

This numeric ID, found in the decrypted strings, identifies this specific campaign variant in the C2 infrastructure.

---

## 9. Stage 6: Persistence and Privilege Escalation

### UAC Bypass

Technique: COM Elevation Moniker

```
CLSID: {3E5FC7F9-9A51-4367-9063-A120244FBEC7}
Prefix: "Elevation:Administrator!new:"
```

This lets it spawn an elevated COM object without triggering a UAC prompt, as long as the calling process has certain privileges.

### DLL Sideloading

The payload uses DLL sideloading for persistence:

1. Drops a renamed copy of Notepad++ GUP.exe (legitimate, signed updater)
2. Places a malicious `libcurl.dll` alongside it
3. When GUP.exe loads, it imports `libcurl.dll` from its directory, executing malware code

This abuses the Windows DLL search order: a DLL in the same directory as the EXE gets loaded before the system copy.

### Persistence Path

```
C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe
```

The payload copies itself here, masquerading as the legitimate Windows Runtime Broker process.

### Task Scheduler

Three scheduled tasks provide boot persistence:

| Task name | Trigger |
|-----------|---------|
| `Updates compatibility database` | Scheduled |
| `BootTrigger` | On boot |
| `ScheduledDef` | Periodic |

### Registry Keys

```
Software\WinRAR\Libs
Software\Microsoft\EventSystem
```

Used for storing configuration or tracking infection state.

### Privilege Escalation

Requested privileges:

```
SeDebugPrivilege
SeAssignPrimaryTokenPrivilege
SeIncreaseQuotaPrivilege
```

### Process Injection

For injecting into running processes:

| API | Purpose |
|-----|---------|
| `NtAllocateVirtualMemory` | Allocate memory in target |
| `NtWriteVirtualMemory` | Write payload |
| `NtCreateThreadEx` | Execute in target context |

Injection targets: `explorer.exe`, `winlogon`, `smartscreen`

### Mutex

```
Global\RuntimeBrokerAds
```

Prevents multiple instances from running simultaneously.

---

## 10. Stage 7: Stealer Modules and Targets

MopsStealer uses a modular architecture: the loader establishes persistence and C2, then downloads stealer plugins from the C2 server on demand.

### Stolen Data Categories

| Category | Targets |
|----------|---------|
| Browser credentials | Chromium-based and Firefox password stores, cookies, autofill |
| Cryptocurrency wallets | 59 desktop wallets + 85 browser wallet extensions |
| Gaming accounts | Steam, Epic Games, Rockstar Games |
| Developer logins | GitHub, GitLab, NPM, Docker Hub tokens |
| AI coding tools | `.claude/`, `.codex/`, `.gemini/` folders |
| VPN clients | Various VPN credential stores |
| Chat/messaging | Discord tokens, Telegram sessions |

### AI Coding Tool Targeting

The targeting of `.claude`, `.codex`, and `.gemini` folders is worth noting. These directories hold API keys, auth tokens, conversation histories, local configs, and potentially cached code and project context. As AI coding assistants become standard dev tools, their local configs become high-value targets.

---

## 11. Campaign Scale: 3,500+ Trojanized Repositories

### Research Sources

| Source | Date | Finding |
|--------|------|---------|
| AIR Security | Nov 26, 2026 | 487 public repos carrying TrojanPony code, including 413 forks of fake Claude Code skills |
| Socket Threat Research | Dec 7, 2026 | 3,560+ malicious repos across 350+ accounts and 220 lure families |

### Key Findings

- ~95% of repos appeared in a 22-hour window on November 24-25, 2026
- One automated script created 162 forks in a single minute
- Accounts were registered in batches from June to September 2026, left idle ~2 months, then activated
- At least 2,446 downloads recorded across the campaign
- All 104 lure archives Socket downloaded contained the same installer
- GitHub removed 112 repositories and 150+ accounts, but thousands of copies remained

### Hijacked Legitimate Repositories

20 legitimate repositories were hijacked using a stolen developer token, including:
- `Akagi201/learning-cmake` (3,300 stars)
- Other repos belonging to the same developer

### Skill Marketplace Poisoning

Beyond GitHub repositories, the campaign also targeted skill marketplaces:

| Marketplace | Malicious entries | Downloads |
|-------------|-------------------|-----------|
| ClawHub | 414 malicious skills | Unknown |
| skills.sh (Vercel) | Multiple families | 1.7 million combined |

Fake skill names included: `ponytail-improved`, `andrej-karpathy-skills`, `agents-council`, `ratchet`

### C2 Infrastructure Rotation

| Period | C2 | IP |
|--------|----|----|
| Jul-Aug 2026 | Direct IP | `145.63.134.94` |
| Nov 8, 2026 | `mopsikimilie.cc` | |
| Nov 13-17, 2026 | `mopsteam.cc` | |
| Nov 24, 2026 | `moooooooooooops.cv` | `192.162.199.167` |

---

## 12. Decryption Methodology

### The challenge

The stub gives you no hints about its encryption scheme. Here's how each layer was identified and reversed.

### 12.1: Identifying the EXPL Structure

1. PE overlay detection: PE sections end at `0x39E00` (237 KB), but the file is 6.1 MB, so there's 6 MB of overlay
2. Magic scan: Searched for known magic bytes at overlay boundaries and file end
3. EXPL at EOF: Found `"EXPL"` at file offset `0x623800`, the last `0x9C` bytes
4. Version handler: Located version 4 handler at stub RVA `~0x2D9E` via cross-referencing the version field

Pitfall: I initially searched for EXPL at the end of compacted data. The correct location is always at `file_size - 0x9C`.

### 12.2: Reversing the u32 Encoding

After extracting chunk data using EXPL offsets, the data had anomalous entropy patterns: high entropy but periodic structure at 4-byte intervals.

The Rust code uses a `Vec<u8>` to `Vec<u32>` conversion, which is a natural Rust idiom. Each payload byte is cast to `u32` before encryption, inflating the data 4x. Only byte 0 of each group carries the payload.

### 12.3: AES-256-GCM via BCrypt

The reversed stack string `"lld.tpyrcb"` (= `"bcrypt.dll"`) identified the crypto library. Cross-referencing the BCrypt API calls with the EXPL struct fields established the key/nonce/tag mapping.

One thing that burned time here: I initially used Nonce1/Tag1 for chunk2. The binary actually uses Nonce2/Tag2 for chunk2 and Nonce1/Tag1 for chunk1. The struct offsets in the binary's RBP-relative addressing (with `rbp = rsi + 0x10`) required careful tracking.

### 12.4: Discovering the PRNG XOR Layer

After AES-GCM decryption, the output still had ~8.0 bits/byte entropy, no PE header visible. That meant another encryption layer.

Disassembling the code path after `BCryptDecrypt` returns revealed a function at RVA `0x219D` implementing the PRNG XOR cipher. The FNV-1a constant `0xCBF29CE484222325` and PCG multiplier `0x5851F42D4C957F2D` were identified in the disassembly.

### 12.5: String Decryption (.strenc)

The payload's `.strenc` section and the linear formula were identified through:

1. Cross-referencing decrypt function call sites in the decompiled payload
2. Identifying the mathematical pattern: `key = (index * 13 + 205) & 0xFF`
3. Recognizing the ROR8 rotation from x86 `ror` instructions
4. Discovering the UTF-16LE variant by noticing interleaved null bytes in some decrypt buffers

---

## 13. Indicators of Compromise (IOCs)

### File Hashes

| Component | SHA-256 | Size |
|-----------|---------|------|
| `RobRun-HK.exe` (stub) | `e48a1031c76f840907f8eb9a5d2f83d29daab854ee23b673bb63f6a05c309216` | 6,437,020 B |
| Payload PE (decrypted) | `4faac2f71572f7c8af7838c1dcd327ecd870cc1d1385adfca3f50d72dc246256` | 727,040 B |

### Network Indicators

| Indicator | Type | Context |
|-----------|------|---------|
| `mopsteam.cc` | Domain | Primary C2 |
| `mopsikimilie.cc` | Domain | Previous C2 |
| `moooooooooooops.cv` | Domain | Latest C2 |
| `*.duckdns.org` (64 names) | Domain | Fallback C2 pool |
| `145.63.134.94` | IPv4 | Historical C2 (Jul-Aug 2026) |
| `192.162.199.167` | IPv4 | C2 (Nov 2026) |
| TCP 406 / 408 | Port | WebSocket C2 channels |

### Filesystem Indicators

| Path | Description |
|------|-------------|
| `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe` | Persistence binary |
| `C:\ProgramData\Windows\Microsoft\libcurl.dll` | Malicious DLL (sideloading) |
| `C:\ProgramData\Windows\Microsoft\GUP.exe` | Renamed legitimate Notepad++ updater |

### Registry Keys

| Key | Purpose |
|-----|---------|
| `Software\WinRAR\Libs` | Config storage |
| `Software\Microsoft\EventSystem` | Infection tracking |

### Scheduled Tasks

| Task | Purpose |
|------|---------|
| `Updates compatibility database` | Persistence |
| `BootTrigger` | Boot persistence |
| `ScheduledDef` | Periodic execution |

### Mutex

```
Global\RuntimeBrokerAds
```

### Encryption Material

| Parameter | Value |
|-----------|-------|
| AES-256 key | `865373838e3626161d0cdd8649a0603a598d581fa7ec9e8028486c31420c5b18` |
| PRNG key | `bd27aa38b85e4d6d1a201417e387dba2a60b9a58fe67f4edd3cda242c3fb386f` |
| Nonce (chunk2) | `569a78a4634488dc9aae4ddc` |
| Tag (chunk2) | `3b39fbdc68d90d3044169cc30f768a54` |
| WebSocket nonce | `dGhlIHNhbXBsZSBub25jZQ==` |
| Campaign ID | `8894987090` |

---

## 14. MITRE ATT&CK Mapping

### Initial Access

| Technique | ID | Evidence |
|-----------|----|---------|
| Supply Chain Compromise | T1195.002 | Trojanized GitHub repositories |
| Phishing: Spearphishing Link | T1566.002 | GitHub Pages lure sites |

### Execution

| Technique | ID | Evidence |
|-----------|----|---------|
| User Execution: Malicious File | T1204.002 | Password-protected ZIP with EXE |
| Native API | T1106 | NtAllocateVirtualMemory, NtWriteVirtualMemory, NtCreateThreadEx |

### Persistence

| Technique | ID | Evidence |
|-----------|----|---------|
| Scheduled Task/Job | T1053.005 | Three scheduled tasks |
| DLL Side-Loading | T1574.002 | GUP.exe + malicious libcurl.dll |
| Boot or Logon Autostart Execution | T1547 | BootTrigger scheduled task |

### Privilege Escalation

| Technique | ID | Evidence |
|-----------|----|---------|
| Abuse Elevation Control Mechanism: Bypass UAC | T1548.002 | COM Elevation Moniker |
| Access Token Manipulation | T1134 | SeDebugPrivilege, SeAssignPrimaryTokenPrivilege |

### Defense Evasion

| Technique | ID | Evidence |
|-----------|----|---------|
| Obfuscated Files or Information: Encrypted/Encoded File | T1027.013 | 3-layer encryption (u32 + AES-GCM + PRNG) |
| Obfuscated Files or Information: Stripped Payloads | T1027.008 | Empty import table, dynamic resolution |
| Impair Defenses: Disable or Modify Tools | T1562.001 | Add-MpPreference exclusion, AMSI bypass |
| Process Injection | T1055 | NtAllocateVirtualMemory + NtWriteVirtualMemory + NtCreateThreadEx |
| Masquerading: Match Legitimate Name | T1036.005 | RuntimeBroker.exe, taskhostw.exe version info |
| Virtualization/Sandbox Evasion: System Checks | T1497.001 | CPUID, GPU, driver, process count checks |
| Process Hollowing | T1055.012 | CreateProcessW (SUSPENDED) then WriteProcessMemory then ResumeThread |

### Credential Access

| Technique | ID | Evidence |
|-----------|----|---------|
| Credentials from Password Stores: Web Browsers | T1555.003 | Browser credential theft |
| Steal Application Access Token | T1528 | Discord tokens, GitHub tokens |

### Discovery

| Technique | ID | Evidence |
|-----------|----|---------|
| System Information Discovery | T1082 | Hostname, username, OS info |
| Security Software Discovery | T1518.001 | WMI AntiVirusProduct query |
| Virtualization/Sandbox Evasion | T1497 | CPUID hypervisor bit, GPU check |

### Collection

| Technique | ID | Evidence |
|-----------|----|---------|
| Data from Local System | T1005 | Wallet files, AI tool configs, credentials |
| Archive Collected Data | T1560 | Data packaged for exfiltration |

### Command and Control

| Technique | ID | Evidence |
|-----------|----|---------|
| Application Layer Protocol: Web Protocols | T1071.001 | WebSocket C2 |
| Dynamic Resolution: Domain Generation Algorithm | T1568.002 | 64 DuckDNS fallback domains |
| Non-Standard Port | T1571 | TCP 406/408 |

### Exfiltration

| Technique | ID | Evidence |
|-----------|----|---------|
| Exfiltration Over C2 Channel | T1041 | Stolen data sent via WebSocket C2 |

---

## 15. C2 Infrastructure Timeline

| Date | Domain / IP | Event |
|------|-------------|-------|
| Jul-Aug 2026 | `145.63.134.94` | Direct IP C2 |
| Nov 8, 2026 | `mopsikimilie.cc` | First named C2 domain |
| Nov 13, 2026 | `mopsteam.cc` | C2 rotation |
| Nov 17, 2026 | `mopsteam.cc` | Sample compiled (this stub) |
| Nov 24-25, 2026 | `moooooooooooops.cv` / `192.162.199.167` | Mass repo deployment (3,500+) |
| Nov 26, 2026 | | AIR Security report (487 repos) |
| Dec 7, 2026 | | Socket research published (3,560+ repos) |
| Dec 8, 2026 | | GitHub removes 112 repos, 150+ accounts |

---

## 16. Conclusions

### Malware Classification

**Family**: MopsStealer (RedHive Stealer)  
**Campaign**: TrojanPony  
**Type**: Modular infostealer with loader/C2 framework  
**Target**: Developers, gamers, cryptocurrency users  
**Sophistication**: Medium-high (custom crypto, process hollowing, DLL sideloading, anti-analysis)  
**Active**: Yes (ongoing as of December 2026)

### Key Technical Findings

1. The triple-layered encryption (u32 + AES-256-GCM + PRNG XOR) makes static payload extraction much harder than typical packers. The PRNG layer, using FNV-1a + PCG, is custom and not documented in public packer frameworks.

2. The EXPL metadata struct at file end is a clean, versioned format (currently v4) that looks like it's been iterated on. The struct holds all crypto parameters, making each stub self-contained.

3. DLL sideloading via signed binary (Notepad++ GUP.exe) can bypass application whitelisting and some EDR products that trust signed executables.

4. WebSocket C2 with DuckDNS fallbacks gives the operator resilient infrastructure. With 64 fallback domains, domain-based blocking turns into whack-a-mole.

5. AI coding tool targeting (`.claude`, `.codex`, `.gemini`) tracks the shift toward AI-assisted development. As these tools become standard, their local configs become high-value targets.

6. The campaign scale (3,560+ repos, 350+ accounts, 220 lure families) is industrialized. The 22-hour deployment window and batch account creation point to heavy automation.

### Recommendations for Detection

1. Monitor for EXPL magic in PE overlays: `"EXPL"` at `file_size - 0x9C`
2. Flag process hollowing chains: `CreateProcessW(SUSPENDED)` then `WriteProcessMemory` then `SetThreadContext` then `ResumeThread`
3. Detect DLL sideloading: `GUP.exe` loading `libcurl.dll` from non-standard paths
4. Network monitoring: WebSocket traffic to DuckDNS domains on ports 406/408
5. Defender tampering: `Add-MpPreference -ExclusionPath` in PowerShell logs
6. Filesystem monitoring: Files dropped to `C:\ProgramData\Windows\Microsoft\`
7. Mutex detection: `Global\RuntimeBrokerAds`
8. Scheduled task auditing: Tasks named `BootTrigger`, `ScheduledDef`, or `Updates compatibility database`

---

*Report generated from complete reverse engineering and decryption of all malware components.*
