# NYX404 Security Scanner (Deep Minimal)

**NYX404 Security Scanner** is a native Windows desktop application built in **C++20** with **Visual Studio 2022**, **CMake**, **Direct2D / DirectWrite / WIC**, and **Windows Security APIs** (`BCrypt`, `WinTrust`, `Crypt32`, `WinHTTP`, `DPAPI`, `ReadDirectoryChangesW`).

It performs isolated, read-only static analysis of Windows `.exe` and `.dll` binaries for malware signatures, PE header/section anomalies, Shannon entropy spikes, suspicious API combinations, embedded strings, Authenticode certificates, and optional **VirusTotal** + **abuse.ch (MalwareBazaar & ThreatFox)** SHA256 reputation lookups.

---

## Key Features

- **Isolated Static PE Scanner**
  - Streaming `BCrypt` SHA256 & MD5 hashing for arbitrarily large files
  - Bounds-checked PE32 / PE32+ parser (headers, ASLR/DEP/CFG mitigations, TLS callbacks, PDB path, checksums, overlays, W^X & packer sections)
  - Per-section & 64-bin Shannon entropy profiling
  - Import & Delay-Import behavioral API categorization (Injection, Keylogging, Ransomware, Spyware, Network/C2, Persistence, Anti-Debug)
  - `WinVerifyTrust` digital signature verification (embedded + Windows Catalog) & `Crypt32` certificate details
  - Bounded ASCII & UTF-16LE embedded string extraction
- **Cloud Threat Intelligence (Hash-Only — Never Uploads Files)**
  - **VirusTotal API v3** (`70+` AV engines, community reputation, scan date)
  - **abuse.ch MalwareBazaar & ThreatFox** (`Auth-Key` lookup for malware families, confidence & IOC references)
  - Auto-check enabled by default whenever keys are configured via Settings (Windows **DPAPI** encrypted) or via `NYX404_VT_API_KEY` / `NYX404_ABUSECH_AUTH_KEY` environment variables
- **Real-Time Folder Guard & Quarantine Vault**
  - Optional `ReadDirectoryChangesW` folder monitoring with desktop tray notifications (never silently deletes or modifies files)
  - User-initiated non-executable `.nyx404quar` vault with SHA256-verified Restore and Permanent Delete
  - Report export to `.txt`, `.json`, and `.html`

---

## Windows Installer & Build Instructions

### Option 1: Run the Install Pack
Run `NYX404Setup.exe` from the Release Install Pack to:
- Install `NYX404Scanner.exe` into `%LOCALAPPDATA%\Programs\NYX404\`
- Create Desktop and Start Menu shortcuts
- Register Windows Uninstall (`NYX404Setup.exe /uninstall` or Windows Settings -> Installed Apps)
- Automatically enable VirusTotal & abuse.ch lookups (and seed DPAPI keys if `nyx404_keys.json` is placed privately beside `NYX404Setup.exe`)

### Option 2: Build from Source (Visual Studio 2022 + CMake)
```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure -V
powershell -ExecutionPolicy Bypass -File .\installer\CreateInstallPack.ps1
```

## Security Notice for GitHub
Never commit personal API keys (`nyx404_keys.json`, `vt_key.bin`, `abuse_key.bin`) to a public GitHub repository. `.gitignore` excludes them by default, and [`.github/workflows/build.yml`](.github/workflows/build.yml) automatically builds and packages clean Release artifacts on GitHub Actions.
