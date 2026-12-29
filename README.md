<div align="center">

<img src="docs/assets/nyx404-icon.png" alt="NYX404 Security Scanner Icon" width="112" />

# NYX404 Security Scanner

**Deep Minimal — Advanced Native C++20 Windows PE & Threat Intelligence Analyzer**

[![Build & Release](https://github.com/nyx404exe/NYX404-Security-Scanner/actions/workflows/build.yml/badge.svg)](https://github.com/nyx404exe/NYX404-Security-Scanner/actions/workflows/build.yml)
[![Latest Release](https://img.shields.io/github/v/release/nyx404exe/NYX404-Security-Scanner?color=0E0F12&label=Install%20Pack)](https://github.com/nyx404exe/NYX404-Security-Scanner/releases)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64)-2A2D34)
![C++](https://img.shields.io/badge/C%2B%2B-20%20%7C%20Direct2D-B91C1C)
![Security](https://img.shields.io/badge/Analysis-Static%20Isolated%20(Zero%20Exec)-047857)

*Built by **[NYX404 (`nyx404exe`)](https://github.com/nyx404exe)** — “Think like an attacker. Defend like a developer.”*

</div>

---

## Interface Preview

<div align="center">
  <img src="docs/assets/dashboard.png" alt="NYX404 Security Scanner — Deep Minimal Dashboard" width="100%" />
</div>

> **Deep Minimal UI** rendered natively in **Direct2D + DirectWrite + WIC** (`60fps` animations, `PerMonitorV2` DPI awareness, zero third-party GUI runtime bloat).

---

## Capabilities & Technical Stack

| Module | Implementation | Key Features |
| :--- | :--- | :--- |
| **Cryptographic Hashing** | Windows `BCrypt` | Single-pass streaming **SHA256** & **MD5** for multi-GB binaries with constant memory |
| **PE32 / PE32+ Parser** | Bounds-Checked Static Reader | COFF/Optional headers, ASLR/DEP/CFG mitigations, entry-point validation, TLS callbacks, Debug PDB paths, checksum verification, overlays |
| **Section & Entropy Engine** | Per-Section + 64-Bin Shannon | Detects `W^X` (`RWX`) sections, packer signatures (`UPX`, `VMProtect`, `Themida`, `ASPack`), zero-raw stubs, and packed entropy profiles |
| **API Behavioral Heuristics** | Import & Delay-Import Table | Flags Process Injection, Process Hollowing, Keyloggers, Screen/Clipboard Spyware, Ransomware Crypto+Enum, Downloaders, Persistence, Anti-Debug |
| **Digital Signatures** | `WinTrust` + `Crypt32` | Verifies embedded Authenticode & Windows Catalog signatures; extracts Subject, Issuer, Serial, SHA1 Thumbprint, and validity window |
| **Embedded Strings** | Bounded ASCII + UTF-16LE | Extracts URLs, `.onion`/webhook endpoints, IPv4s, UNC paths, Registry `Run` persistence keys, shell commands, and ransom/spy keywords |
| **Cloud Threat Intel** | `WinHTTP` (Hash-Only) | Optional **VirusTotal API v3** (`70+` AV engines) & **abuse.ch** (**MalwareBazaar** + **ThreatFox**) via SHA256 — **never uploads files** |
| **Real-Time Guard** | `ReadDirectoryChangesW` | Optional folder monitor inspecting newly created executables with tray alerts — **never silently deletes or modifies user files** |
| **Quarantine Vault** | Non-Executable `.nyx404quar` | Explicit user-confirmed isolation with SHA256-verified Restore and Permanent Delete |

---

## Architecture Pipeline

```mermaid
flowchart LR
    A[Select / Drop EXE or DLL] --> B[Read-Only File Mapping & BCrypt SHA256/MD5]
    B --> C[Bounds-Checked PE32/PE32+ & Entropy]
    B --> D[WinVerifyTrust + Crypt32 Certificate]
    B --> E[ASCII / UTF-16LE String Extractor]
    C & D & E --> F[Modular Detection Engine]
    F --> G[Local IOC DB + API Heuristics]
    F --> H[Optional VirusTotal & abuse.ch SHA256 Lookup]
    G & H --> I[Risk Score 0-100 & Technical Report TXT/JSON/HTML]
```

---

## Risk Classification

| Risk Level | Score | Meaning |
| :--- | :---: | :--- |
| **CLEAN** | `0–7` | No suspicious indicators or threat intelligence matches detected |
| **LOW** | `8–29` | Minor structural or informational capability indicators observed |
| **MEDIUM** | `30–64` | Multiple unusual heuristic, entropy, or behavioral indicators detected |
| **HIGH** | `65–100` | Matched local/cloud threat intelligence signature or multiple strong risk indicators |
| **UNKNOWN** | — | Empty, unreadable, or insufficient analysis data |

> **Heuristic Transparency:** Behavioral, API, entropy, and string detections highlight potentially risky capabilities or structural anomalies and **do not constitute definitive proof** that a file is malicious.

---

## Installation

### Option 1: Windows Install Pack (Recommended)
Download **`NYX404Setup.exe`** (or **`NYX404SecurityScanner-Win64-InstallPack.zip`**) from the [**Releases**](https://github.com/nyx404exe/NYX404-Security-Scanner/releases) page:
1. Run `NYX404Setup.exe` (supports `/S` for silent install and `/uninstall` to remove).
2. Installs cleanly to `%LOCALAPPDATA%\Programs\NYX404\NYX404Scanner.exe` without requiring admin rights.
3. Creates Start Menu & Desktop shortcuts and enables Cloud Threat Intel auto-lookup defaults.

### Option 2: Enabling Cloud Threat Intelligence (Optional, Free)
- **VirusTotal API v3**: Get a free key at [virustotal.com](https://www.virustotal.com/) and save it in **`06 SETTINGS`**.
- **abuse.ch Auth-Key (MalwareBazaar & ThreatFox)**: Get a free key at [auth.abuse.ch](https://auth.abuse.ch/) and save it in **`06 SETTINGS`**.
- Both keys are encrypted at rest using **Windows DPAPI** (`CryptProtectData`), or can be supplied via `NYX404_VT_API_KEY` and `NYX404_ABUSECH_AUTH_KEY` environment variables.

### Option 3: Build from Source (Visual Studio 2022 + CMake)
```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure -V
```
To generate the standalone Windows Install Pack (`NYX404Setup.exe` + ZIP):
```powershell
powershell -ExecutionPolicy Bypass -File .\installer\CreateInstallPack.ps1
```

---

## Safety Guarantees

1. **Zero Execution** — Scanned binaries are opened read-only and are never loaded (`LoadLibrary`) or executed.
2. **OS Integrity** — Never disables Windows Defender, SmartScreen, or system security policies.
3. **Non-Destructive** — Never silently deletes or alters user files; quarantine requires explicit confirmation.
4. **Privacy First** — VirusTotal & abuse.ch queries transmit **SHA256 hashes only**; local API keys are DPAPI-encrypted.

---

<div align="center">

Made with C++20 & Windows Native APIs by **[nyx404exe](https://github.com/nyx404exe)**

</div>
