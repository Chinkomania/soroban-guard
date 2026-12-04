use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

const PATTERNS: [&str; 2] = ["todo!", "unimplemented!"];

/// SG007 - placeholders left in shipping contract code.
pub struct TodoUnimplemented;

impl Rule for TodoUnimplemented {
    fn id(&self) -> &'static str {
        "SG007"
    }

    fn title(&self) -> &'static str {
        "Unfinished code in contract"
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
                    Severity::Low,
                    index,
                    format!("`{pattern}` marks unfinished code; implement it before deploying"),
                ));
                from = index + pattern.len();
            }
        }
    }
}
