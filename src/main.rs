mod rules;
mod scanner;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let target = match parse_target_arg(env::args().skip(1)) {
        Ok(Some(path)) => path,
        Ok(None) => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("Error: {msg}");
            print_usage();
            return ExitCode::from(2);
        }
    };

    if !target.exists() {
        eprintln!("Error: path does not exist: {}", target.display());
        return ExitCode::from(2);
    }

    let rules = match rules::default_rules() {
        Ok(r) => r,
        Err(err) => {
            eprintln!("Error: failed to compile detection rules: {err}");
            return ExitCode::from(2);
        }
    };

    let findings = match scanner::scan_directory(&target, &rules) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("Error: scan failed: {err}");
            return ExitCode::from(2);
        }
    };

    if findings.is_empty() {
        println!("Clean: no secrets or risks found in {}", target.display());
        return ExitCode::SUCCESS;
    }

    for finding in &findings {
        if finding.line > 0 {
            println!(
                "{}:{} [{}] {}",
                finding.path.display(),
                finding.line,
                finding.rule,
                finding.masked
            );
        } else {
            println!(
                "{} [{}] {}",
                finding.path.display(),
                finding.rule,
                finding.masked
            );
        }
    }

    eprintln!("Found {} potential secret risk(s).", findings.len());
    ExitCode::FAILURE
}

fn parse_target_arg(mut args: impl Iterator<Item = String>) -> Result<Option<PathBuf>, String> {
    match args.next() {
        None => Ok(Some(PathBuf::from("."))),
        Some(arg) if arg == "-h" || arg == "--help" => Ok(None),
        Some(arg) => {
            if let Some(extra) = args.next() {
                return Err(format!("unexpected extra argument: {extra}"));
            }
            Ok(Some(PathBuf::from(arg)))
        }
    }
}

fn print_usage() {
    println!("Usage: secret-scan [PATH]");
    println!("Scans PATH (default: '.') for exposed secrets and unignored .env files.");
}
