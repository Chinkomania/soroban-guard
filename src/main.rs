use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use soroban_guard::{report, rules, scan_source, Config, Finding, Severity};

struct Options {
    paths: Vec<String>,
    format: String,
    fail_on: Option<Severity>,
    disable: Vec<String>,
    exclude: Vec<String>,
    baseline: Option<String>,
    write_baseline: Option<String>,
    list_rules: bool,
    strict: bool,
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
        exclude: Vec::new(),
        baseline: None,
        write_baseline: None,
        list_rules: false,
        strict: false,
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
            "--list-rules" => options.list_rules = true,
            "--format" => {
                i += 1;
                let value = args.get(i).ok_or("--format requires a value")?;
                if value != "text" && value != "json" && value != "sarif" {
                    return Err(format!(
                        "unknown format `{value}` (expected text, json, or sarif)"
                    ));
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
            "--exclude" => {
                i += 1;
                let value = args.get(i).ok_or("--exclude requires a value")?;
                options.exclude.push(value.clone());
            }
            "--baseline" => {
                i += 1;
                let value = args.get(i).ok_or("--baseline requires a value")?;
                options.baseline = Some(value.clone());
            }
            "--write-baseline" => {
                i += 1;
                let value = args.get(i).ok_or("--write-baseline requires a value")?;
                options.write_baseline = Some(value.clone());
            }
            "--strict" | "--fail-on-read-error" => options.strict = true,
            other if other.starts_with("--") => {
                return Err(format!("unknown option `{other}` (try --help)"));
            }
            other => options.paths.push(other.to_string()),
        }
        i += 1;
    }

    if options.list_rules {
        print_rules();
        return Ok(ExitCode::SUCCESS);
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
        collect_files(Path::new(path), &options.exclude, &mut files)?;
    }
    if files.is_empty() {
        eprintln!("warning: no .rs files found in the provided paths");
    }

    let mut findings = Vec::new();
    for file in &files {
        let source = match std::fs::read_to_string(file) {
            Ok(source) => source,
            Err(error) if options.strict => {
                return Err(format!("failed to read {}: {error}", file.display()));
            }
            Err(error) => {
                eprintln!("warning: skipping {}: {error}", file.display());
                continue;
            }
        };
        let display = file.to_string_lossy().to_string();
        findings.append(&mut scan_source(&display, &source, &config));
    }

    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
    });

    if let Some(path) = &options.write_baseline {
        write_baseline_file(path, &findings)?;
    }

    if let Some(path) = &options.baseline {
        let known = load_baseline(path)?;
        findings.retain(|finding| !known.contains(&baseline_key(finding)));
    }

    let output = match options.format.as_str() {
        "json" => report::render_json(&findings),
        "sarif" => report::render_sarif(&findings),
        _ => report::render_text(&findings),
    };
    print!("{output}");
    let _ = std::io::stdout().flush();

    let failed = if options.write_baseline.is_some() {
        false
    } else {
        options
            .fail_on
            .map(|threshold| findings.iter().any(|finding| finding.severity >= threshold))
            .unwrap_or(false)
    };

    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn print_rules() {
    println!("ID     SEVERITY TITLE");
    for meta in rules::catalog() {
        println!("{:<6} {:<7} {}", meta.id, meta.severity, meta.title);
    }
}

fn normalize(path: &str) -> String {
    path.replace('\\', "/").trim_end_matches('/').to_string()
}

fn baseline_key(finding: &Finding) -> String {
    format!(
        "{}\t{}\t{}",
        finding.rule_id,
        normalize(&finding.path),
        finding.line
    )
}

fn load_baseline(path: &str) -> Result<HashSet<String>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("failed to read baseline {path}: {error}"))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(normalize)
        .collect())
}

fn write_baseline_file(path: &str, findings: &[Finding]) -> Result<(), String> {
    let mut tokens: Vec<String> = findings.iter().map(baseline_key).collect();
    tokens.sort();
    tokens.dedup();
    let mut content = String::from("# soroban-guard baseline v1\n");
    for token in &tokens {
        content.push_str(token);
        content.push('\n');
    }
    std::fs::write(path, content)
        .map_err(|error| format!("failed to write baseline {path}: {error}"))?;
    eprintln!(
        "wrote {} baseline entr{} to {path}",
        tokens.len(),
        if tokens.len() == 1 { "y" } else { "ies" }
    );
    Ok(())
}

fn collect_files(path: &Path, excludes: &[String], out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !excludes.is_empty() {
        let current = normalize(&path.to_string_lossy());
        let skip = excludes.iter().any(|exclude| {
            let exclude = normalize(exclude);
            !exclude.is_empty() && current.contains(&exclude)
        });
        if skip {
            return Ok(());
        }
    }

    if path.is_dir() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
            .map_err(|error| format!("failed to read directory {}: {error}", path.display()))?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .collect();
        entries.sort();
        for entry in entries {
            collect_files(&entry, excludes, out)?;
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
    soroban-guard --list-rules

ARGS:
    <PATH>...              Files or directories to scan (directories are searched recursively)

OPTIONS:
    --format <fmt>         Output format: text, json, or sarif (default: text)
    --fail-on <level>      Exit non-zero when a finding at or above this level is present.
                           Levels: low, medium, high, none (default: high)
    --disable <IDs>        Comma-separated rule identifiers to skip, e.g. SG001,SG005
    --exclude <path>       Skip any path containing this substring (repeatable)
    --baseline <file>      Suppress findings listed in a baseline file
    --write-baseline <file> Write the current findings to a baseline file and exit 0
    --strict               Fail (exit 2) on unreadable or non-UTF-8 files instead of skipping
    --list-rules           Print all rules with their default severity and exit
    -h, --help             Print this help
    -V, --version          Print the version

EXAMPLES:
    soroban-guard contracts/
    soroban-guard contracts/lib.rs --format json --fail-on medium
    soroban-guard contracts/ --exclude target --exclude tests
    soroban-guard contracts/ --write-baseline .soroban-guard-baseline.txt
    soroban-guard contracts/ --baseline .soroban-guard-baseline.txt
    soroban-guard contracts/ --format sarif > results.sarif",
        version = env!("CARGO_PKG_VERSION")
    );
}
