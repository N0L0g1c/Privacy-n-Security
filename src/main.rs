#![cfg_attr(windows, windows_subsystem = "windows")]

mod cli;
mod config;
mod engine;
#[cfg(windows)]
mod gui;
mod policies;
mod sys;

use std::process::ExitCode;

use crate::cli::{help_text, parse_args};
use crate::engine::Engine;
use crate::policies::{Level, APP_NAME, APP_VERSION};
use crate::sys::{attach_parent_console_if_needed, harden_process_security, LogLevel, SystemBackend};

fn main() -> ExitCode {
    harden_process_security();

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.is_empty() {
        return launch_gui();
    }

    let opts = match parse_args(&raw_args) {
        Ok(o) => o,
        Err(err) => {
            attach_parent_console_if_needed();
            eprintln!("Error: {err}");
            return ExitCode::from(1);
        }
    };

    if opts.gui {
        return launch_gui();
    }

    attach_parent_console_if_needed();

    if opts.version {
        println!("{APP_NAME} v{APP_VERSION}");
        return ExitCode::SUCCESS;
    }

    #[cfg(windows)]
    {
        run_cli_with_backend(&sys::WinSystem, &opts)
    }

    #[cfg(not(windows))]
    {
        let _ = opts;
        eprintln!("{APP_NAME} only runs on Windows.");
        ExitCode::from(1)
    }
}

fn launch_gui() -> ExitCode {
    #[cfg(windows)]
    {
        let code = gui::run_gui();
        ExitCode::from(code as u8)
    }
    #[cfg(not(windows))]
    {
        eprintln!("{APP_NAME} GUI only runs on Windows.");
        ExitCode::from(1)
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn run_cli_with_backend<B: SystemBackend>(backend: &B, opts: &cli::CliOptions) -> ExitCode {
    let mut engine = Engine::new(backend, opts.dry_run, opts.no_backup, opts.debug).with_sink(
        |level, msg| match level {
            LogLevel::Error => eprintln!("[ERROR] {msg}"),
            LogLevel::Warning => println!("[WARN]  {msg}"),
            LogLevel::Success => println!("[OK]    {msg}"),
            LogLevel::Debug => println!("[DEBUG] {msg}"),
            LogLevel::Info => println!("[INFO]  {msg}"),
        },
    );

    if let Some(token) = &opts.log_token {
        if let Err(err) = engine.attach_token_output(token) {
            eprintln!("Error: {err}");
            return ExitCode::from(1);
        }
    }

    engine.init_dirs();

    if opts.help {
        let backup = engine.backup_dir().display().to_string();
        print!("{}", help_text(&backup));
        return ExitCode::SUCCESS;
    }

    let backup_path = opts
        .restore_backup
        .clone()
        .or_else(|| opts.restore_backup_name.as_ref().map(|n| engine.backup_dir().join(n)));

    let has_mutating_op = opts.all
        || opts.conservative
        || opts.recommended
        || opts.aggressive
        || opts.restore
        || backup_path.is_some()
        || !opts.actions.is_empty();

    if opts.status && !has_mutating_op {
        let report = engine.scan_status();
        let text = if opts.json {
            engine.format_status_json(&report)
        } else {
            engine.format_status_cli(&report)
        };
        print!("{text}");
        engine.write_output_block(&text);
        return ExitCode::SUCCESS;
    }

    if !has_mutating_op {
        let report = engine.scan_status();
        print!("{}", engine.format_status_cli(&report));
        let backup = engine.backup_dir().display().to_string();
        print!("\n{}", help_text(&backup));
        return ExitCode::SUCCESS;
    }

    if !backend.is_admin() && !opts.dry_run {
        engine.log(
            LogLevel::Error,
            "Administrator privileges are required (or use --dry-run).",
        );
        engine.log(
            LogLevel::Info,
            "Right-click terminal -> Run as administrator, then re-run.",
        );
        return ExitCode::from(1);
    }

    println!("{APP_NAME} v{APP_VERSION}");
    println!("=====================================");

    if opts.dry_run {
        engine.log(
            LogLevel::Warning,
            "DRY-RUN mode: no permanent changes will be made.",
        );
    }

    if let Some(path) = backup_path {
        if let Err(err) = engine.restore_from_backup(&path) {
            engine.log(LogLevel::Error, &format!("Rollback failed: {err}"));
            return ExitCode::from(1);
        }
    } else if opts.restore {
        engine.restore_defaults();
    } else if opts.all || opts.aggressive {
        engine.log(LogLevel::Info, "Applying aggressive/full privacy hardening...");
        engine.apply_actions(Level::Aggressive.preset_actions(), true);
        engine.log(LogLevel::Success, "Aggressive/full privacy hardening complete");
    } else if opts.recommended {
        engine.log(LogLevel::Info, "Applying recommended privacy settings...");
        engine.apply_actions(Level::Recommended.preset_actions(), false);
        engine.log(LogLevel::Success, "Recommended privacy settings applied");
    } else if opts.conservative {
        engine.log(LogLevel::Info, "Applying conservative privacy settings...");
        engine.apply_actions(Level::Conservative.preset_actions(), false);
        engine.log(LogLevel::Success, "Conservative privacy settings applied");
    } else {
        engine.apply_actions(&opts.actions, false);
        engine.log(LogLevel::Success, "Selected privacy actions complete");
    }

    engine.save_registry_backup();

    if opts.status {
        let report = engine.scan_status();
        let text = if opts.json {
            engine.format_status_json(&report)
        } else {
            engine.format_status_cli(&report)
        };
        print!("{text}");
        engine.write_output_block(&text);
    }

    let log_path = engine.log_file_path().display().to_string();
    engine.log(LogLevel::Info, &format!("Done. Log: {log_path}"));

    if engine.had_errors {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}
