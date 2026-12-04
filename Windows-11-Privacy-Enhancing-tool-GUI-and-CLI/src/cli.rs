use std::path::PathBuf;

use crate::config::{validate_backup_filename, validate_log_token};
use crate::policies::{Action, APP_NAME, APP_VERSION};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CliOptions {
    pub actions: Vec<Action>,
    pub all: bool,
    pub conservative: bool,
    pub recommended: bool,
    pub aggressive: bool,
    pub restore: bool,
    pub restore_backup: Option<PathBuf>,
    pub restore_backup_name: Option<String>,
    pub status: bool,
    pub json: bool,
    pub dry_run: bool,
    pub no_backup: bool,
    pub debug: bool,
    pub gui: bool,
    pub help: bool,
    pub version: bool,
    pub log_token: Option<String>,
    pub has_any_args: bool,
}

fn push_unique(actions: &mut Vec<Action>, action: Action) {
    if !actions.contains(&action) {
        actions.push(action);
    }
}

fn normalize_flag(raw: &str) -> Option<String> {
    let stripped = raw.strip_prefix("--").or_else(|| raw.strip_prefix('-'))?;
    if stripped.is_empty() {
        return None;
    }
    let normalized: String = stripped
        .chars()
        .filter(|&c| c != '-' && c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    Some(normalized)
}

pub fn parse_args<I, S>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut opts = CliOptions::default();
    let mut iter = args.into_iter();

    while let Some(raw) = iter.next() {
        opts.has_any_args = true;
        let arg = raw.as_ref();
        let Some(norm) = normalize_flag(arg) else {
            return Err(format!("Unexpected argument: {arg}"));
        };

        match norm.as_str() {
            "all" => opts.all = true,
            "telemetry" => push_unique(&mut opts.actions, Action::Telemetry),
            "tracking" => push_unique(&mut opts.actions, Action::Tracking),
            "advertising" => push_unique(&mut opts.actions, Action::Advertising),
            "aicopilot" | "copilot" | "recall" => push_unique(&mut opts.actions, Action::AiCopilot),
            "edge" => push_unique(&mut opts.actions, Action::Edge),
            "cortana" => push_unique(&mut opts.actions, Action::Cortana),
            "location" => push_unique(&mut opts.actions, Action::Location),
            "tasks" | "scheduledtasks" => push_unique(&mut opts.actions, Action::ScheduledTasks),
            "networksecurity" | "network" => {
                push_unique(&mut opts.actions, Action::NetworkSecurity)
            }
            "bloatware" => push_unique(&mut opts.actions, Action::Bloatware),
            "services" => push_unique(&mut opts.actions, Action::Services),
            "windowsupdate" => push_unique(&mut opts.actions, Action::WindowsUpdate),
            "onedrive" => push_unique(&mut opts.actions, Action::OneDrive),
            "windowshello" => push_unique(&mut opts.actions, Action::WindowsHello),
            "feedback" => push_unique(&mut opts.actions, Action::Feedback),
            "conservative" => opts.conservative = true,
            "recommended" => opts.recommended = true,
            "aggressive" => opts.aggressive = true,
            "restore" => opts.restore = true,
            "restorebackup" => {
                let p = iter
                    .next()
                    .ok_or_else(|| "Missing file path for --restore-backup".to_string())?;
                opts.restore_backup = Some(PathBuf::from(p.as_ref()));
            }
            "restorebackupname" => {
                let name = iter
                    .next()
                    .ok_or_else(|| "Missing filename for --restore-backup-name".to_string())?;
                if !validate_backup_filename(name.as_ref()) {
                    return Err("Invalid backup filename for --restore-backup-name".to_string());
                }
                opts.restore_backup_name = Some(name.as_ref().to_string());
            }
            "status" => opts.status = true,
            "json" => opts.json = true,
            "dryrun" => opts.dry_run = true,
            "nobackup" => opts.no_backup = true,
            "debug" | "debugmode" => opts.debug = true,
            "gui" => opts.gui = true,
            "h" | "help" => opts.help = true,
            "v" | "version" => opts.version = true,
            "logtoken" => {
                let token = iter
                    .next()
                    .ok_or_else(|| "Missing value for --log-token".to_string())?;
                let tok = token.as_ref();
                if !validate_log_token(tok) {
                    return Err("Invalid --log-token value".to_string());
                }
                opts.log_token = Some(tok.to_string());
            }
            _ => return Err(format!("Unknown option: {arg} (use --help for usage)")),
        }
    }

    Ok(opts)
}

pub fn help_text(backup_dir: &str) -> String {
    format!(
        r#"{APP_NAME} v{APP_VERSION}

USAGE:
    windows-privacy-guard.exe [OPTIONS]
    (Run with no arguments or --gui to open the graphical interface.)

PRIVACY & SECURITY ACTIONS:
    --all                Apply full privacy & security hardening
    --telemetry          Disable telemetry, CEIP, dumps, handwriting & WER sharing
    --tracking           Disable activity feed, clipboard cloud sync, typing & search tracking
    --advertising        Disable advertising ID, Spotlight, suggested apps & Explorer ads
    --ai-copilot         Disable Windows Recall, Copilot, Click to Do & Bing search highlights
    --edge               Disable Edge telemetry, sidebar & shopping; enforce Strict tracking block
    --cortana            Disable Cortana / assistant search policies
    --location           Disable location services policies
    --tasks              Disable Windows telemetry & diagnostic scheduled tasks
    --network-security   Disable LLMNR, mDNS, WPAD, AutoRun, Wi-Fi Sense & P2P updates; enable Defender PUA
    --bloatware          Remove common Microsoft consumer AppX apps
    --services           Disable DiagTrack / Xbox telemetry services
    --windows-update     Limit driver/metadata pulls (does not disable updates)
    --onedrive           Disable OneDrive sync policy
    --windows-hello      Disable biometrics (breaks Hello sign-in)
    --feedback           Disable feedback notifications / SIUF

LEVELS:
    --conservative       Telemetry + Advertising + AI/Copilot + Location + Feedback
    --recommended        Conservative + Tracking + Edge + Tasks + Network/Security + Services
    --aggressive         Full set including Hello, OneDrive, Bloatware, Update metadata & WerSvc

UTILITIES:
    --gui                Launch the native graphical interface
    --status             Show current privacy-related status and score
    --json               Output --status as machine-readable JSON
    --restore            Restore common Windows defaults (and re-enable scheduled tasks)
    --restore-backup <f> Roll back exact registry values from a saved registry_backup_*.json
    --dry-run            Show what would change without writing
    --no-backup          Skip JSON registry backup
    --debug              Verbose logging
    -h, --help           Show this help
    -V, --version        Show version

COMPATIBILITY:
    PowerShell-style flags (e.g. -Conservative, -DryRun, -AiCopilot, -NetworkSecurity) are also accepted.

EXAMPLES:
    windows-privacy-guard.exe --status
    windows-privacy-guard.exe --status --json
    windows-privacy-guard.exe --recommended
    windows-privacy-guard.exe --dry-run --aggressive
    windows-privacy-guard.exe --restore-backup "%USERPROFILE%\.privacy-guard\backups\registry_backup_20261204_183000.json"
    windows-privacy-guard.exe --restore

NOTES:
    - Run elevated (Administrator) for real changes; --status and --dry-run do not require elevation.
    - Backup rollback strictly enforces an allowlist of managed privacy keys.
    - Backups: {backup_dir}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_new_and_legacy_flags() {
        let opts = parse_args([
            "-Telemetry",
            "--ai-copilot",
            "-Edge",
            "--tasks",
            "--network-security",
            "--windows-update",
            "-DryRun",
            "--status",
            "--json",
        ])
        .expect("should parse");
        assert_eq!(
            opts.actions,
            vec![
                Action::Telemetry,
                Action::AiCopilot,
                Action::Edge,
                Action::ScheduledTasks,
                Action::NetworkSecurity,
                Action::WindowsUpdate,
            ]
        );
        assert!(opts.dry_run);
        assert!(opts.status);
        assert!(opts.json);
    }

    #[test]
    fn rejects_unknown_flag_and_traversal_inputs() {
        assert!(parse_args(["--not-a-real-flag"]).is_err());
        assert!(parse_args(["--log-token", "../../etc/passwd"]).is_err());
        assert!(parse_args(["--restore-backup-name", "../evil.json"]).is_err());
    }

    #[test]
    fn accepts_valid_backup_name_and_log_token() {
        let opts = parse_args([
            "--restore-backup-name",
            "registry_backup_20261204_183000.json",
            "--log-token",
            "0123456789abcdef0123456789abcdef",
        ])
        .expect("valid args");
        assert_eq!(
            opts.restore_backup_name.as_deref(),
            Some("registry_backup_20261204_183000.json")
        );
        assert_eq!(
            opts.log_token.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
    }
}
