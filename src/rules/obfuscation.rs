use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

const PATTERNS: [&str; 6] = [
    "transmute",
    "include_bytes!",
    "include_str!",
    "from_utf8_unchecked",
    "as *const",
    "as *mut",
];

/// SG103 – low-level primitives often used to hide or smuggle behaviour
/// (reinterpreting memory, embedding opaque blobs, unchecked conversions).
pub struct Obfuscation;

impl Rule for Obfuscation {
    fn id(&self) -> &'static str {
        "SG103"
    }

    fn title(&self) -> &'static str {
        "Obfuscation primitive in contract"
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
                    format!("Low-level primitive `{pattern}` can hide malicious behaviour; review carefully"),
                ));
                from = index + pattern.len();
            }
        }
    }
}
