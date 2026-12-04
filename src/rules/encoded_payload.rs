use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

/// SG106 – a very long hexadecimal or base64-looking string literal, which can
/// conceal an embedded payload or encoded command.
pub struct EncodedPayload;

impl Rule for EncodedPayload {
    fn id(&self) -> &'static str {
        "SG106"
    }

    fn title(&self) -> &'static str {
        "Long encoded string literal"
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
            if inner.len() >= 128 && (is_hex(inner) || is_base64(inner)) {
                out.push(make_finding(
                    file,
                    self.id(),
                    self.title(),
                    Severity::Medium,
                    i,
                    "Long encoded string literal (>=128 chars) may conceal an embedded payload; review its contents"
                        .to_string(),
                ));
            }

            i = j + 1;
        }
    }
}

fn is_hex(value: &str) -> bool {
    value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_base64(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}
