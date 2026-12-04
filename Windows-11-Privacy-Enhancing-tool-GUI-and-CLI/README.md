# Windows Privacy Guard (Rust Portable Edition)

Single-file portable `.exe` rewrite of [Windows-11-Privacy-Enhancing-tool-GUI-and-CLI](https://github.com/Vassbrekke/Windows-11-Privacy-Enhancing-tool-GUI-and-CLI) in Rust using native Win32 APIs.

- **One transportable `.exe`** (~440 KB) — no Python, no external `.ps1` scripts, no runtime DLLs (`vcruntime`, `libgcc`, etc.).
- **Native Win32 GUI + CLI** in the same binary:
  - Double-click `windows-privacy-guard.exe` (or run with `--gui`) to open the native GUI with zero console flash.
  - Pass CLI flags to run from PowerShell or Command Prompt (supports both `--kebab-case` and PowerShell `-PascalCase` flags).

## Usage

### GUI

Double-click `windows-privacy-guard.exe`:

1. Click **Recommended** (or choose **Conservative** / **Aggressive** / **Custom** checkboxes).
2. Optionally check **Dry run** to preview without making changes.
3. Click **Apply Privacy Protection** (prompts UAC elevation automatically when needed).
4. Use **Scan Current Status**, **Report**, **Backup UI**, **Restore UI**, or **Restore Windows Defaults** as needed.

### CLI

```powershell
# Show current privacy status and score (no admin needed)
.\windows-privacy-guard.exe --status

# Preview changes without writing (no admin needed)
.\windows-privacy-guard.exe --dry-run --conservative

# Apply presets (run terminal as Administrator)
.\windows-privacy-guard.exe --conservative
.\windows-privacy-guard.exe --recommended
.\windows-privacy-guard.exe --aggressive

# Apply individual toggles (both --kebab-case and -PascalCase work)
.\windows-privacy-guard.exe --telemetry --tracking --advertising --feedback
.\windows-privacy-guard.exe -Telemetry -Tracking -Advertising -Feedback

# Restore common policy/service defaults (does not reinstall removed AppX apps)
.\windows-privacy-guard.exe --restore
```

## What It Covers

| Area | Actions |
|------|---------|
| Telemetry | `AllowTelemetry`, CEIP, Windows Error Reporting, tailored experiences |
| Tracking | Activity feed/upload, web search tracking, speech model updates |
| Advertising | Advertising ID, consumer/cloud content suggestions |
| Cortana | `AllowCortana`, web search assistant policies |
| Location | LocationAndSensors policies |
| Services | Disables `DiagTrack`, `dmwappushservice`, Xbox services (`WerSvc` in Aggressive only; `WSearch` left enabled) |
| Windows Update | Limits driver/metadata network pulls (**does not** disable Windows Update) |
| OneDrive | Disables sync policy and stops `OneDrive.exe` |
| Windows Hello | Disables biometrics policy (breaks Hello sign-in) |
| Bloatware | Removes common Microsoft consumer AppX + provisioned packages (keeps Camera & Sticky Notes) |
| Feedback | SIUF and feedback notification policies |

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
- **DLL hijacking mitigation**: calls `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` and `SetDllDirectoryW("")` at process entry so running the portable `.exe` from `Downloads\` cannot side-load untrusted DLLs.
- **Direct Win32 APIs** for Registry (`KEY_WOW64_64KEY`), Service Control Manager, process termination, and token elevation checks.
- **Hardened UAC self-elevation**: re-launches the executable itself via `ShellExecuteExW("runas")` with validated enum flags and a 128-bit CSPRNG (`BCryptGenRandom`) log token (`create_new`, symlink-checked, size-capped) — no temporary `.ps1` wrapper scripts in `%TEMP%`.
- **Safe AppX handling**: invokes PowerShell only for optional bloatware checks/removal via the resolved `System32` absolute path (`GetSystemDirectoryW`) using `-NoProfile -NonInteractive -EncodedCommand` over a compile-time allowlist.
- **Embedded manifest**: `asInvoker` execution level, Common Controls v6, and `PerMonitorV2` DPI awareness.

## Files & Logs Written at Runtime

- Engine log: `%TEMP%\privacy-guard.log`
- UI config: `%USERPROFILE%\.privacy-guard\config.json`
- Registry backups & HTML reports: `%USERPROFILE%\.privacy-guard\backups\`

## License

[MIT](LICENSE) — Copyright © 2026 Vassbrekke AS.
