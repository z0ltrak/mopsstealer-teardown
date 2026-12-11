# mopsstealer-teardown

Reverse engineering of a MopsStealer (RedHive Stealer) sample from the TrojanPony campaign. Modular infostealer distributed through 3,500+ trojanized GitHub repositories. Full payload decryption, string extraction, detection rules, and campaign research.

---

## Kill Chain

```
Trojanized GitHub repo (game mod / AI tool / crack)
   │
   ├─ GitHub Pages lure site -> password-protected ZIP
   │
   └─ RobRun-HK.exe (Rust stub, 6.1 MB)
       │
       ├─ PE overlay (6 MB encrypted payload)
       │   │
       │   ├─ Layer 1: u32-LE encoding (each byte -> 4 bytes)
       │   ├─ Layer 2: AES-256-GCM (BCrypt API)
       │   └─ Layer 3: PRNG XOR (FNV-1a + PCG stream cipher)
       │
       ├─ EXPL metadata struct (last 0x9C bytes of file)
       │   └─ Keys, nonces, tags, offsets, sizes
       │
       └─ Process hollowing -> decrypted payload
           │
           ├─ .strenc string encryption
           ├─ VM/sandbox detection (CPUID, GPU, drivers)
           ├─ Defender exclusion + AMSI bypass
           ├─ UAC bypass (COM Elevation Moniker)
           ├─ DLL sideloading persistence (GUP.exe + libcurl.dll)
           ├─ Task Scheduler persistence
           ├─ WebSocket C2 (mopsteam.cc, 64x .duckdns.org)
           └─ Modular stealer plugins from C2
               ├─ Browser credentials
               ├─ 59 desktop wallets + 85 extensions
               ├─ Gaming accounts (Steam, Epic, Rockstar)
               ├─ Developer tokens (GitHub, GitLab, NPM)
               └─ AI coding tools (.claude, .codex, .gemini)
```

---

## Sample Hashes

| Component | SHA-256 | Size |
|-----------|---------|------|
| `RobRun-HK.exe` (stub) | `e48a1031c76f840907f8eb9a5d2f83d29daab854ee23b673bb63f6a05c309216` | 6,437,020 B |
| Payload PE (decrypted) | `4faac2f71572f7c8af7838c1dcd327ecd870cc1d1385adfca3f50d72dc246256` | 727,040 B |

---

## What is in this repo

```
mopsstealer-teardown/
├── README.md                           <- this file
├── analysis/
│   ├── full_chain_report.md            <- complete technical report (16 sections)
│   └── blog_post.md                    <- methodology-focused writeup
├── tools/
│   ├── decrypt_payload.py              <- 3-layer decryption pipeline (u32 -> AES-GCM -> PRNG XOR)
│   ├── decrypt_strings.py              <- .strenc section string decryptor
│   └── README.md                       <- tool usage documentation
├── detection/
│   ├── mopsstealer.yar                 <- YARA rules (stub + payload)
│   └── mopsstealer_sigma.yml           <- Sigma rules (persistence, C2, evasion, injection)
├── iocs/
│   └── indicators.md                   <- structured IOC list with detection commands
└── samples/
    └── README.md                       <- sample hashes (no binaries distributed)
```

---

## Why this matters

- 3,560+ trojanized GitHub repos across 350+ accounts, deployed in a 22-hour window
- 1.7 million downloads of poisoned skills from the skills.sh marketplace
- 20 legitimate repos hijacked with a stolen developer token (including 3,300-star repos)
- Targets AI coding tool folders: `.claude`, `.codex`, `.gemini`
- Triple-layered encryption makes static payload extraction much harder than typical packers
- Still active as of December 2026

---

## IOCs at a glance

### Network

```
mopsteam.cc             (primary C2)
mopsikimilie.cc         (previous C2)
moooooooooooops.cv      (latest C2)
*.duckdns.org           (64 fallback names)
145.63.134.94           (historical IP)
192.162.199.167         (Nov 2026 IP)
TCP/406, TCP/408        (WebSocket C2 ports)
```

### Filesystem

```
C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe
C:\ProgramData\Windows\Microsoft\libcurl.dll
C:\ProgramData\Windows\Microsoft\GUP.exe
```

### Markers

```
EXPL magic at file_size - 0x9C
Mutex: Global\RuntimeBrokerAds
Campaign ID: 8894987090
Scheduled tasks: BootTrigger, ScheduledDef, Updates compatibility database
```

---

## Quick detection

```bash
# YARA scan
yara -r detection/mopsstealer.yar /path/to/scan/

# Check persistence directory
dir "C:\ProgramData\Windows\Microsoft\"

# Check for C2 connections
netstat -an | findstr ":406 :408"

# Check DuckDNS DNS cache
powershell "Get-DnsClientCache | Where-Object { $_.Entry -like '*.duckdns.org' }"

# Check scheduled tasks
powershell "Get-ScheduledTask | Where-Object { $_.TaskName -in @('BootTrigger','ScheduledDef','Updates compatibility database') }"

# Check mutex
handle.exe -a "RuntimeBrokerAds"
```

---

## C2 Infrastructure Timeline

| Date | Domain / IP | Event |
|------|-------------|-------|
| Jul-Aug 2026 | `145.63.134.94` | Direct IP C2 |
| Nov 8, 2026 | `mopsikimilie.cc` | First named domain |
| Nov 13, 2026 | `mopsteam.cc` | C2 rotation |
| Nov 18, 2026 | | This sample compiled |
| Nov 24-25, 2026 | `moooooooooooops.cv` | Mass repo deployment (3,500+) |
| Nov 26, 2026 | | AIR Security report (487 repos) |
| Dec 7, 2026 | | Socket research (3,560+ repos) |
| Dec 8, 2026 | | GitHub removes 112 repos, 150+ accounts |

---

## Original source

Sample recovered from a trojanized GitHub repository distributing fake game hack tools as part of the TrojanPony campaign.

---

*All analysis conducted for educational and defensive research purposes.*
