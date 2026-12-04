use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

const PATTERNS: [&str; 4] = ["unsafe {", "unsafe fn", "unsafe impl", "unsafe trait"];

/// SG006 - use of `unsafe` in contract code, which defeats Rust's memory
/// safety guarantees and is rarely justified in Soroban contracts.
pub struct UnsafeBlock;

impl Rule for UnsafeBlock {
    fn id(&self) -> &'static str {
        "SG006"
    }

    fn title(&self) -> &'static str {
        "Unsafe code in contract"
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
                    "`unsafe` bypasses Rust's safety guarantees; isolate and document it or remove it"
                        .to_string(),
                ));
                from = index + pattern.len();
            }
        }
    }
}
