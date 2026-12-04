use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

const PATTERNS: [&str; 7] = [
    ".unwrap(",
    ".expect(",
    "panic!",
    "assert!",
    "assert_eq!",
    "assert_ne!",
    "unreachable!",
];

/// SG003 – panicking constructs that can be reached from untrusted input and
/// turn into a denial-of-service vector for the contract.
pub struct PanicOnInput;

impl Rule for PanicOnInput {
    fn id(&self) -> &'static str {
        "SG003"
    }

    fn title(&self) -> &'static str {
        "Unconditional panic in contract code"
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
                    Severity::Medium,
                    index,
                    format!(
                        "`{}` can panic; validate input and return a Result instead",
                        pattern.trim_end_matches('(')
                    ),
                ));
                from = index + pattern.len();
            }
        }
    }
}
