use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

/// SG002 – integer arithmetic using bare operators instead of the checked or
/// saturating variants, which can overflow and trap the contract.
pub struct UncheckedArithmetic;

impl Rule for UncheckedArithmetic {
    fn id(&self) -> &'static str {
        "SG002"
    }

    fn title(&self) -> &'static str {
        "Unchecked arithmetic in contract code"
    }

    fn check(&self, file: &SourceFile, out: &mut Vec<Finding>) {
        let mut offset = 0usize;

        for line in file.masked.split_inclusive('\n') {
            if let Some((pos, op)) = first_operator(line) {
                let index = offset + pos;
                out.push(make_finding(
                    file,
                    self.id(),
                    self.title(),
                    Severity::Medium,
                    index,
                    format!(
                        "Arithmetic using `{op}` is not overflow-checked; use checked_* or saturating_* variants"
                    ),
                ));
            }
            offset += line.len();
        }
    }
}

/// Find the first arithmetic operator on a line, ignoring tokens that only
/// contain `+`, `-`, or `*` but are not binary arithmetic.
fn first_operator(line: &str) -> Option<(usize, &'static str)> {
    let bytes = line.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let op = match bytes[i] {
            b'+' => "+",
            b'-' => "-",
            b'*' => "*",
            _ => {
                i += 1;
                continue;
            }
        };

        if is_compound_or_arrow(bytes, i) {
            i += 1;
            continue;
        }
        if bytes[i] == b'*' && is_pointer_or_deref(bytes, i) {
            i += 1;
            continue;
        }
        if bytes[i] == b'-' && is_unary_minus(bytes, i) {
            i += 1;
            continue;
        }
        if !has_operands(bytes, i) {
            i += 1;
            continue;
        }
        if is_generic_bound(line, i) {
            i += 1;
            continue;
        }
        return Some((i, op));
    }

    None
}

fn is_compound_or_arrow(bytes: &[u8], i: usize) -> bool {
    if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
        return true;
    }
    bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'>'
}

fn prev_non_space(bytes: &[u8], i: usize) -> Option<u8> {
    let mut j = i;
    while j > 0 {
        j -= 1;
        if !bytes[j].is_ascii_whitespace() {
            return Some(bytes[j]);
        }
    }
    None
}

fn next_non_space(bytes: &[u8], i: usize) -> Option<u8> {
    let mut j = i;
    while j < bytes.len() {
        if !bytes[j].is_ascii_whitespace() {
            return Some(bytes[j]);
        }
        j += 1;
    }
    None
}

fn word_after(bytes: &[u8], i: usize) -> &str {
    let mut j = i;
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    let start = j;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    std::str::from_utf8(&bytes[start..j]).unwrap_or("")
}

fn is_pointer_or_deref(bytes: &[u8], i: usize) -> bool {
    let word = word_after(bytes, i + 1);
    if word == "const" || word == "mut" {
        return true;
    }
    match prev_non_space(bytes, i) {
        None => true,
        Some(prev) => matches!(
            prev,
            b'(' | b',' | b'=' | b':' | b'[' | b'{' | b'!' | b';' | b'&' | b'<' | b'>' | b'*'
        ),
    }
}

fn is_unary_minus(bytes: &[u8], i: usize) -> bool {
    match prev_non_space(bytes, i) {
        None => true,
        Some(prev) => matches!(
            prev,
            b'(' | b','
                | b'='
                | b':'
                | b'['
                | b'{'
                | b'!'
                | b';'
                | b'&'
                | b'|'
                | b'<'
                | b'>'
                | b'+'
                | b'-'
                | b'*'
                | b'/'
                | b'%'
        ),
    }
}

fn has_operands(bytes: &[u8], i: usize) -> bool {
    let prev = match prev_non_space(bytes, i) {
        Some(value) => value,
        None => return false,
    };
    let next = match next_non_space(bytes, i + 1) {
        Some(value) => value,
        None => return false,
    };

    let prev_ok = prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b')' | b']' | b'}');
    let next_ok = next.is_ascii_alphanumeric() || matches!(next, b'_' | b'(' | b'[' | b'&' | b'!');
    prev_ok && next_ok
}

fn is_generic_bound(line: &str, i: usize) -> bool {
    let prefix = &line.as_bytes()[..i];
    let last_lt = prefix.iter().rposition(|&b| b == b'<');
    let last_gt = prefix.iter().rposition(|&b| b == b'>');

    if let Some(lt) = last_lt {
        if last_gt.map(|gt| lt > gt).unwrap_or(true) {
            if let Some(colon) = prefix.iter().rposition(|&b| b == b':') {
                if colon > lt {
                    return true;
                }
            }
        }
    }

    if let Some(where_pos) = find_bytes(prefix, b"where ") {
        if let Some(colon) = prefix.iter().rposition(|&b| b == b':') {
            if colon > where_pos {
                return true;
            }
        }
    }

    false
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
