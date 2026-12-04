use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

const PATTERNS: [&str; 7] = [
    "std::process",
    "Command::new",
    "std::net",
    "TcpStream",
    "reqwest",
    "std::env::var",
    "std::env::var_os",
];

/// SG104 – host I/O (processes, sockets, environment) inside contract code.
/// Soroban contracts are sandboxed; attempts to reach the host are a strong
/// malware / escape signal.
pub struct ExternalIo;

impl Rule for ExternalIo {
    fn id(&self) -> &'static str {
        "SG104"
    }

    fn title(&self) -> &'static str {
        "External I/O in contract code"
    }

    fn check(&self, file: &SourceFile, out: &mut Vec<Finding>) {
        for pattern in PATTERNS {
            let mut from = 0usize;
            while let Some(rel) = file.masked[from..].find(pattern) {
                let index = from + rel;
                out.push(make_finding(
                    file,
                    self.id(),
                    self.title(),
                    Severity::High,
                    index,
                    format!("External I/O `{pattern}` found; contracts must not reach the host network, process, or environment"),
                ));
                from = index + pattern.len();
            }
        }
    }
}
