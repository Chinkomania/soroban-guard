use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

/// SG004 – string literals that look like Stellar secret seeds, public keys,
/// or 32-byte hex values embedded directly in the source.
pub struct HardcodedSecret;

impl Rule for HardcodedSecret {
    fn id(&self) -> &'static str {
        "SG004"
    }

    fn title(&self) -> &'static str {
        "Hardcoded key material in source"
    }

    fn check(&self, file: &SourceFile, out: &mut Vec<Finding>) {
        let src = &file.original;
        let bytes = src.as_bytes();
        let mut i = 0usize;

        while i < bytes.len() {
            if bytes[i] != b'"' {
                i += 1;
                continue;
            }

            let start = i + 1;
            let mut j = start;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == b'"' {
                    break;
                }
                j += 1;
            }

            if j >= bytes.len() {
                break;
            }

            let inner = &src[start..j];
            if let Some((severity, kind)) = classify(inner) {
                out.push(make_finding(
                    file,
                    self.id(),
                    self.title(),
                    severity,
                    i,
                    format!("Possible hardcoded Stellar {kind} detected in a string literal"),
                ));
            }

            i = j + 1;
        }
    }
}

fn classify(value: &str) -> Option<(Severity, &'static str)> {
    let value = value.trim();

    if value.len() == 56 {
        let base32 = value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b));
        if base32 {
            match value.as_bytes()[0] {
                b'S' => return Some((Severity::High, "secret seed")),
                b'G' => return Some((Severity::Medium, "public key")),
                _ => {}
            }
        }
    }

    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some((Severity::Medium, "key or hash"));
    }

    None
}
