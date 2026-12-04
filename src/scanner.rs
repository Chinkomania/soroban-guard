//! Lightweight source utilities used by the rules.
//!
//! The scanner keeps two views of every file:
//! * `original` – the raw source, used for accurate snippets and secrets.
//! * `masked`   – the same bytes with comments and string/char literals
//!   blanked out with spaces. Masking preserves byte offsets, so an index
//!   found in `masked` is valid in `original`, but braces or keywords that
//!   appear inside comments or strings can no longer confuse the rules.

/// A loaded source file together with its masked view.
#[derive(Clone, Debug)]
pub struct SourceFile {
    pub path: String,
    pub original: String,
    pub masked: String,
}

/// A function discovered in (masked) source.
#[derive(Clone, Debug)]
pub struct Function {
    pub name: String,
    pub name_index: usize,
    pub body_open: usize,
    pub body_close: usize,
    pub is_public: bool,
}

impl SourceFile {
    pub fn new(path: String, original: String) -> Self {
        let masked = mask(&original);
        SourceFile {
            path,
            original,
            masked,
        }
    }

    /// 1-based (line, column) for a byte index into the source.
    pub fn loc(&self, index: usize) -> (usize, usize) {
        line_col(&self.original, index)
    }

    /// Text of the 1-based line containing a finding.
    pub fn line_text(&self, line: usize) -> String {
        self.original
            .lines()
            .nth(line.saturating_sub(1))
            .unwrap_or("")
            .to_string()
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Replace comments and string/char literal contents with spaces.
/// Length and newlines are preserved so byte offsets stay valid.
pub fn mask(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = bytes.to_vec();
    let n = bytes.len();
    let mut i = 0;

    while i < n {
        let b = bytes[i];

        // Raw string, optionally byte-prefixed (`r"..."`, `r#"..."#`, `br#"..."#`).
        if let Some(end) = raw_string_end(bytes, i) {
            mask_bytes(&mut out, bytes, i, end);
            i = end + 1;
            continue;
        }

        // Line comment.
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            while i < n && bytes[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
        }
        // Block comment (Rust allows nesting).
        else if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            let mut depth = 1i32;
            while i < n && depth > 0 {
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                } else {
                    if bytes[i] != b'\n' {
                        out[i] = b' ';
                    }
                    i += 1;
                }
            }
        }
        // String literal, optionally a byte string (`b"..."`).
        else if b == b'"' || (b == b'b' && i + 1 < n && bytes[i + 1] == b'"') {
            let start = if b == b'b' { i + 1 } else { i };
            let mut j = start + 1;
            while j < n {
                if bytes[j] == b'\\' && j + 1 < n {
                    out[j] = b' ';
                    out[j + 1] = b' ';
                    j += 2;
                    continue;
                }
                if bytes[j] == b'"' {
                    break;
                }
                if bytes[j] != b'\n' {
                    out[j] = b' ';
                }
                j += 1;
            }
            i = if j < n { j + 1 } else { j };
        }
        // Char literal (but not a lifetime such as `'a`).
        else if b == b'\'' {
            if let Some(end) = char_literal_end(bytes, i) {
                mask_bytes(&mut out, bytes, i, end);
                i = end + 1;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }

    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

/// Blank the bytes in `[start, end]`, preserving newlines so byte offsets and
/// line numbers stay valid.
fn mask_bytes(out: &mut [u8], bytes: &[u8], start: usize, end: usize) {
    let mut k = start;
    while k <= end && k < bytes.len() {
        if bytes[k] != b'\n' {
            out[k] = b' ';
        }
        k += 1;
    }
}

/// If a raw string starts at `i`, return the index of its final character.
/// Handles `r"..."`, `r#"..."#`, `r##"..."##`, and byte variants (`br#"..."#`).
fn raw_string_end(bytes: &[u8], i: usize) -> Option<usize> {
    let n = bytes.len();
    if i > 0 && is_ident_byte(bytes[i - 1]) {
        return None;
    }

    let r = if bytes[i] == b'r' {
        i
    } else if bytes[i] == b'b' && i + 1 < n && bytes[i + 1] == b'r' {
        i + 1
    } else {
        return None;
    };

    let mut j = r + 1;
    let mut hashes = 0usize;
    while j < n && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= n || bytes[j] != b'"' {
        return None;
    }

    let mut k = j + 1;
    while k < n {
        if bytes[k] == b'"' {
            let mut matched = 0usize;
            while matched < hashes && k + 1 + matched < n && bytes[k + 1 + matched] == b'#' {
                matched += 1;
            }
            if matched == hashes {
                return Some(k + hashes);
            }
        }
        k += 1;
    }
    None
}

/// If a char literal starts at `i`, return the index of its closing quote.
/// Returns `None` for lifetimes (`'a`, `'static`).
fn char_literal_end(bytes: &[u8], i: usize) -> Option<usize> {
    let n = bytes.len();
    if i + 1 >= n {
        return None;
    }

    if bytes[i + 1] == b'\\' {
        let mut j = i + 2;
        if j >= n {
            return None;
        }
        if bytes[j] == b'u' && j + 1 < n && bytes[j + 1] == b'{' {
            j += 2;
            while j < n && bytes[j] != b'}' {
                j += 1;
            }
            if j < n {
                j += 1;
            }
        } else if bytes[j] == b'x' {
            j += 3;
        } else {
            j += 1;
        }
        if j < n && bytes[j] == b'\'' {
            return Some(j);
        }
        return None;
    }

    let width = utf8_width(bytes[i + 1])?;
    let close = i + 1 + width;
    if close < n && bytes[close] == b'\'' {
        Some(close)
    } else {
        None
    }
}

fn utf8_width(byte: u8) -> Option<usize> {
    match byte {
        0x00..=0x7F => Some(1),
        0xC2..=0xDF => Some(2),
        0xE0..=0xEF => Some(3),
        0xF0..=0xF4 => Some(4),
        _ => None,
    }
}

/// Find the byte index of `target` in `[from, end)`.
pub fn find_byte(src: &str, from: usize, end: usize, target: u8) -> Option<usize> {
    let bytes = src.as_bytes();
    let end = end.min(bytes.len());
    let mut i = from.min(bytes.len());
    while i < end {
        if bytes[i] == target {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Given the index of a `{`, return the index of its matching `}`.
pub fn find_matching(src: &str, open: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    if open >= bytes.len() || bytes[open] != b'{' {
        return None;
    }
    let mut depth = 0i32;
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Collect functions whose `fn` token lies in `[start, end)`.
pub fn find_functions(source: &str, start: usize, end: usize) -> Vec<Function> {
    let bytes = source.as_bytes();
    let end = end.min(bytes.len());
    let mut funcs = Vec::new();
    let mut i = start;

    while i + 2 <= end {
        if &bytes[i..i + 2] == b"fn"
            && (i == 0 || !is_ident_byte(bytes[i - 1]))
            && i + 2 < end
            && bytes[i + 2].is_ascii_whitespace()
        {
            if let Some((name, name_index)) = read_ident(source, i + 2, end) {
                if let Some(open) = find_byte(source, name_index + name.len(), end, b'{') {
                    if let Some(close) = find_matching(source, open) {
                        let is_public = line_before_contains(source, i, "pub");
                        funcs.push(Function {
                            name,
                            name_index,
                            body_open: open,
                            body_close: close,
                            is_public,
                        });
                        i = close + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    funcs
}

fn read_ident(src: &str, from: usize, end: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    let end = end.min(bytes.len());
    let mut i = from;
    while i < end && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < end && is_ident_byte(bytes[i]) {
        i += 1;
    }
    if i == start {
        return None;
    }
    Some((src[start..i].to_string(), start))
}

fn line_before_contains(src: &str, idx: usize, needle: &str) -> bool {
    let bytes = src.as_bytes();
    let mut s = idx.min(bytes.len());
    while s > 0 && bytes[s - 1] != b'\n' {
        s -= 1;
    }
    src[s..idx].contains(needle)
}

/// 1-based (line, column) of a byte index.
pub fn line_col(src: &str, index: usize) -> (usize, usize) {
    let bytes = src.as_bytes();
    let index = index.min(bytes.len());
    let mut line = 1usize;
    let mut column = 1usize;
    let mut i = 0;
    while i < index {
        if bytes[i] == b'\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
        i += 1;
    }
    (line, column)
}
