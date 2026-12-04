use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use soroban_guard::{report, scan_source, Config, Severity};

struct Options {
    paths: Vec<String>,
    format: String,
    fail_on: Option<Severity>,
    disable: Vec<String>,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(args: Vec<String>) -> Result<ExitCode, String> {
    let mut options = Options {
        paths: Vec::new(),
        format: "text".to_string(),
        fail_on: Some(Severity::High),
        disable: Vec::new(),
    };

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => {
                print_help();
                return Ok(ExitCode::SUCCESS);
            }
            "-V" | "--version" => {
                println!("soroban-guard {}", env!("CARGO_PKG_VERSION"));
                return Ok(ExitCode::SUCCESS);
            }
            "scan" => {}
            "--format" => {
                i += 1;
                let value = args.get(i).ok_or("--format requires a value")?;
                if value != "text" && value != "json" {
                    return Err(format!("unknown format `{value}` (expected text or json)"));
                }
                options.format = value.clone();
            }
            "--fail-on" => {
                i += 1;
                let value = args.get(i).ok_or("--fail-on requires a value")?;
                if value.eq_ignore_ascii_case("none") {
                    options.fail_on = None;
                } else {
                    options.fail_on = Some(
                        Severity::parse(value)
                            .ok_or_else(|| format!("invalid severity `{value}`"))?,
                    );
                }
            }
            "--disable" => {
                i += 1;
                let value = args.get(i).ok_or("--disable requires a value")?;
                for part in value.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        options.disable.push(trimmed.to_string());
                    }
                }
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown option `{other}` (try --help)"));
            }
            other => options.paths.push(other.to_string()),
        }
        i += 1;
    }

    if options.paths.is_empty() {
        print_help();
        return Err("no input paths provided".to_string());
    }

    let config = Config {
        disabled: options.disable.clone(),
    };

    let mut files: Vec<PathBuf> = Vec::new();
    for path in &options.paths {
        collect_files(Path::new(path), &mut files)?;
    }
    if files.is_empty() {
        eprintln!("warning: no .rs files found in the provided paths");
    }

    let mut findings = Vec::new();
    for file in &files {
        let source = std::fs::read_to_string(file)
            .map_err(|error| format!("failed to read {}: {error}", file.display()))?;
        let display = file.to_string_lossy().to_string();
        findings.append(&mut scan_source(&display, &source, &config));
    }

    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
    });

    let output = if options.format == "json" {
        report::render_json(&findings)
    } else {
        report::render_text(&findings)
    };
    print!("{output}");
    let _ = std::io::stdout().flush();

    let failed = options
        .fail_on
        .map(|threshold| findings.iter().any(|finding| finding.severity >= threshold))
        .unwrap_or(false);

    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if path.is_dir() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
            .map_err(|error| format!("failed to read directory {}: {error}", path.display()))?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .collect();
        entries.sort();
        for entry in entries {
            collect_files(&entry, out)?;
        }
    } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
        out.push(path.to_path_buf());
    }
    Ok(())
}

fn print_help() {
    println!(
        "soroban-guard {version} - static security linter for Soroban contracts

USAGE:
    soroban-guard [scan] <PATH>... [OPTIONS]

ARGS:
    <PATH>...            Files or directories to scan (directories are searched recursively)

OPTIONS:
    --format <text|json> Output format (default: text)
    --fail-on <level>    Exit non-zero when a finding at or above this level is present.
                         Levels: low, medium, high, none (default: high)
    --disable <IDs>      Comma-separated rule identifiers to skip, e.g. SG001,SG005
    -h, --help           Print this help
    -V, --version        Print the version

EXAMPLES:
    soroban-guard contracts/
    soroban-guard contracts/lib.rs --format json --fail-on medium
    soroban-guard contracts/ --disable SG002",
        version = env!("CARGO_PKG_VERSION")
    );
}
