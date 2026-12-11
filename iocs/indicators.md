# MopsStealer (TrojanPony): Indicators of Compromise

## File Hashes

### Stub (Loader)

| Algorithm | Hash |
|-----------|------|
| SHA-256 | `e48a1031c76f840907f8eb9a5d2f83d29daab854ee23b673bb63f6a05c309216` |
| MD5 | `1fa2a948b285fdea46dc3bdd7d8d03f0` |

### Decrypted Payload

| Algorithm | Hash |
|-----------|------|
| SHA-256 | `4faac2f71572f7c8af7838c1dcd327ecd870cc1d1385adfca3f50d72dc246256` |
| MD5 | `5fe5ba93c810a232d422c26098d0f812` |

---

## Network Indicators

### C2 Domains

```
mopsteam.cc
mopsikimilie.cc
moooooooooooops.cv
```

### C2 IP Addresses

```
145.63.134.94
192.162.199.167
```

### DuckDNS Fallback Suffix

```
*.duckdns.org (64 dynamic DNS names)
```

### Ports

```
TCP/406
TCP/408
```

### Protocol

```
WebSocket with hardcoded nonce: dGhlIHNhbXBsZSBub25jZQ==
```

---

## Filesystem Indicators

### Persistence Paths

```
C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe
C:\ProgramData\Windows\Microsoft\libcurl.dll
C:\ProgramData\Windows\Microsoft\GUP.exe
```

### Registry Keys

```
HKCU\Software\WinRAR\Libs
HKCU\Software\Microsoft\EventSystem
```

### Scheduled Tasks

```
Updates compatibility database
BootTrigger
ScheduledDef
```

### Mutex

```
Global\RuntimeBrokerAds
```

---

## String Markers

### EXPL Structure

```
Magic: "EXPL" at file_size - 0x9C
Version: 4
```

### .strenc Section

Payload PE contains a `.strenc` section with encrypted strings.  
Decryption formula: `key = ((index * 13) + 205) & 0xFF`, combined with ROR8 rotation.

### Campaign ID

```
8894987090
```

### Protocol Strings

```
ready
version
ping
pong
getinfo
task
1.0.0
```

### PDB Path

```
pe_stub.pdb
```

### Version Info Masquerade

```
Original filename: Client.exe
Product name: Local Application
Payload impersonates: taskhostw.exe / "Performance Monitor Agent"
```

---

## Encryption Material

### AES-256-GCM

```
Key:    865373838e3626161d0cdd8649a0603a598d581fa7ec9e8028486c31420c5b18
Nonce1: 20e1520c935f32fd01cf15a7
Tag1:   9baef79147e30188d0a61e5f8d422f08
Nonce2: 569a78a4634488dc9aae4ddc
Tag2:   3b39fbdc68d90d3044169cc30f768a54
```

### PRNG Seed

```
bd27aa38b85e4d6d1a201417e387dba2a60b9a58fe67f4edd3cda242c3fb386f
```

---

## COM UAC Bypass

```
CLSID: {3E5FC7F9-9A51-4367-9063-A120244FBEC7}
Moniker prefix: Elevation:Administrator!new:
```

---

## Anti-Analysis Checks

### VM/Sandbox Detection

```
VBoxGuest, VBoxSF, VBoxMouse, VBoxVideo (VirtualBox drivers)
vmci, vmhgfs, vmmouse, vmrawdsk, vmusbmouse (VMware drivers)
QEMU, Parallels, Xen (GPU/driver name strings)
CPUID leaf 1, ECX bit 31 (hypervisor present)
```

### AMSI

```
amsi.dll
AmsiOpenSession
```

### Anti-Kill

```
RtlSetProcessIsCritical
```

### Process Injection Targets

```
explorer.exe
winlogon
smartscreen
```

### Requested Privileges

```
SeDebugPrivilege
SeAssignPrimaryTokenPrivilege
SeIncreaseQuotaPrivilege
```

---

## Defender Evasion

```powershell
powershell -Command "Add-MpPreference -ExclusionPath 'C:\ProgramData\Windows\Microsoft'"
```

---

## Quick Detection Commands

### YARA scan

```bash
yara -r detection/mopsstealer.yar /path/to/scan/
```

### Filesystem check

```bash
# Check persistence directory
ls -la "C:\ProgramData\Windows\Microsoft\"

# Check for RuntimeBroker in wrong location
Get-Process | Where-Object { $_.Path -like "*ProgramData*RuntimeBroker*" }
```

### Network check

```bash
# Check for C2 connections
netstat -an | findstr ":406 :408"

# Check DNS for DuckDNS lookups
Get-DnsClientCache | Where-Object { $_.Entry -like "*.duckdns.org" }
```

### Registry check

```powershell
Get-ItemProperty -Path "HKCU:\Software\WinRAR\Libs" -ErrorAction SilentlyContinue
Get-ItemProperty -Path "HKCU:\Software\Microsoft\EventSystem" -ErrorAction SilentlyContinue
```

### Scheduled task check

```powershell
Get-ScheduledTask | Where-Object {
    $_.TaskName -in @("Updates compatibility database", "BootTrigger", "ScheduledDef")
}
```

### Mutex check

```powershell
# Using Sysinternals handle.exe
handle.exe -a "RuntimeBrokerAds"
```

---

## Related YARA & Sigma Rules

See `detection/mopsstealer.yar` and `detection/mopsstealer_sigma.yml` in this repository.
