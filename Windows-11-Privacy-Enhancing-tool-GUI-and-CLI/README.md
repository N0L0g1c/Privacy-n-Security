# Windows Privacy Guard (Rust Portable Edition)

Single-file portable `.exe` rewrite of [Windows-11-Privacy-Enhancing-tool-GUI-and-CLI](https://github.com/Vassbrekke/Windows-11-Privacy-Enhancing-tool-GUI-and-CLI) in Rust using native Win32 APIs, expanded with modern Windows 11 privacy & security hardening.

- **One transportable `.exe`** (~450 KB) — no Python, no external `.ps1` scripts, no runtime DLLs (`vcruntime`, `libgcc`, etc.).
- **Native Win32 GUI + CLI** in the same binary:
  - Double-click `windows-privacy-guard.exe` (or run with `--gui`) to open the native GUI with zero console flash.
  - Pass CLI flags to run from PowerShell or Command Prompt (supports both `--kebab-case` and PowerShell `-PascalCase` flags).

## Usage

### GUI

Double-click `windows-privacy-guard.exe`:

1. Click **Recommended** (or choose **Conservative** / **Aggressive** / **Custom** checkboxes).
2. Optionally check **Dry run** to preview without making changes.
3. Click **Apply Privacy Protection** (prompts UAC elevation automatically when needed).
4. Use **Scan Current Status**, **Report**, **Backup UI**, **Restore UI**, **Rollback Backup...**, or **Restore Defaults**.

### CLI

```powershell
# Show current privacy & security status and score (no admin needed)
.\windows-privacy-guard.exe --status
.\windows-privacy-guard.exe --status --json

# Preview changes without writing (no admin needed)
.\windows-privacy-guard.exe --dry-run --recommended

# Apply presets (run terminal as Administrator)
.\windows-privacy-guard.exe --conservative
.\windows-privacy-guard.exe --recommended
.\windows-privacy-guard.exe --aggressive

# Apply individual toggles (both --kebab-case and -PascalCase work)
.\windows-privacy-guard.exe --telemetry --ai-copilot --edge --tasks --network-security
.\windows-privacy-guard.exe -Telemetry -AiCopilot -Edge -Tasks -NetworkSecurity

# Roll back exact previous registry values from a saved JSON backup
.\windows-privacy-guard.exe --restore-backup "$env:USERPROFILE\.privacy-guard\backups\registry_backup_YYYYMMDD_HHMMSS.json"

# Restore common policy, service, and scheduled-task defaults (does not reinstall removed AppX apps)
.\windows-privacy-guard.exe --restore
```

## What It Covers (15 Areas)

| Area | Actions |
|------|---------|
| Telemetry | `AllowTelemetry`, CEIP, dump/diagnostic log limits, OneSettings, handwriting reports, WER, tailored experiences |
| Tracking | Activity feed/upload, clipboard history & cloud sync, typing/ink insights, Start/Explorer recent tracking, web search |
| Advertising | Advertising ID, Lock Screen Spotlight, SoftLanding, silent app installs, Settings/Start suggestions, File Explorer ads |
| Copilot & Windows AI | Disables Windows Recall (`AllowRecallEnablement=0`, `DisableAIDataAnalysis=1`), Click to Do, Copilot, Bing search highlights |
| Edge & Browser Telemetry | Disables Edge telemetry, personalization, sidebar, shopping, typosquatting & search suggestions; enables Do Not Track & Strict tracking prevention |
| Cortana | `AllowCortana`, web search assistant policies |
| Location | LocationAndSensors policies |
| Telemetry Scheduled Tasks | Disables 13 telemetry/CEIP/diagnostic scheduled tasks (`Microsoft Compatibility Appraiser`, `Consolidator`, `UsbCeip`, `DmClient`, etc.) |
| Network & Security Hardening | Disables LLMNR (blocks Responder MITM), mDNS broadcasts, WPAD auto-proxy MITM, Remote Assistance, AutoRun on all drives, Wi-Fi Sense, and P2P Delivery Optimization; enables Defender PUA blocking |
| Services | Disables `DiagTrack`, `dmwappushservice`, Xbox services (`WerSvc` in Aggressive only; `WSearch` left enabled) |
| Windows Update | Limits driver/metadata network pulls (**does not** disable Windows Update) |
| OneDrive | Disables sync policy and stops `OneDrive.exe` |
| Windows Hello | Disables biometrics policy (breaks Hello sign-in) |
| Bloatware | Removes common Microsoft consumer AppX + provisioned packages (keeps Camera & Sticky Notes) |
| Feedback | SIUF and feedback notification policies |

**Presets:**
- **Conservative:** Telemetry, Advertising, Copilot & Windows AI, Location, Feedback
- **Recommended:** Conservative + Tracking, Edge, Telemetry Scheduled Tasks, Network & Security Hardening, Services
- **Aggressive / All:** All 15 areas including OneDrive, Windows Hello, Bloatware, Windows Update metadata, and `WerSvc`

## Building the Portable `.exe`

Run commands inside the `Windows-11-Privacy-Enhancing-tool-GUI-and-CLI` folder.

### On Windows (MSVC, static CRT)

```powershell
cargo build --release
```

Output: `target\release\windows-privacy-guard.exe`

### Cross-compile from Linux (MinGW-w64)

```bash
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```

Output: `target/x86_64-pc-windows-gnu/release/windows-privacy-guard.exe`

### Run Unit Tests

```bash
cargo test
```

## Security Design

- **Memory-safe Rust** with a single dependency (`windows-sys` from Microsoft on Windows targets; zero third-party runtime crates).
- **PE binary exploit mitigations**: `DYNAMICBASE`, `HIGHENTROPYVA`, `NXCOMPAT`, `TSAWARE` (and `CETCOMPAT` on MSVC).
- **Runtime process mitigations**: calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`, `SetDllDirectoryW("")`, and `SetProcessMitigationPolicy(ProcessImageLoadPolicy)` (`NoRemoteImages`, `NoLowMandatoryLabelImages`, `PreferSystem32Images`) at startup to block DLL side-loading from `Downloads\`, UNC shares, or low-integrity directories.
- **Direct Win32 APIs** for Registry (`KEY_WOW64_64KEY`), Service Control Manager, process termination, and token elevation checks.
- **Allowlisted registry backup rollback**: `--restore-backup` and the GUI **Rollback Backup...** button strictly verify every `(Hive, Path, Name)` against the compile-time allowlist of managed privacy keys so a tampered backup JSON can never touch arbitrary registry paths.
- **Hardened UAC self-elevation**: re-launches the executable itself via `ShellExecuteExW("runas")` with validated enum flags and a 128-bit CSPRNG (`BCryptGenRandom`) log token (`create_new`, symlink-checked, size-capped) — no temporary `.ps1` wrapper scripts in `%TEMP%`.
- **Verified system binaries only**: `schtasks.exe` and `powershell.exe` (AppX only) are resolved via `GetSystemDirectoryW()` to `System32` absolute paths — immune to `PATH` hijacking.
- **Symlink & size defenses**: config/backup reads reject symlinks and enforce strict byte limits; runtime logs are written inside `%USERPROFILE%\.privacy-guard\` rather than shared `%TEMP%`.

## Files & Logs Written at Runtime

- Engine log: `%USERPROFILE%\.privacy-guard\privacy-guard.log`
- UI config: `%USERPROFILE%\.privacy-guard\config.json`
- Registry backups & HTML reports: `%USERPROFILE%\.privacy-guard\backups\`

## License

[MIT](LICENSE) — Copyright © 2026 Vassbrekke AS.
