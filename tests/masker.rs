//! Focused tests for the source masker: literals and comments must be blanked
//! without changing byte offsets, so rules never fire on string contents.

use soroban_guard::scanner::mask;
use soroban_guard::{scan_source, Config};

fn assert_invariants(src: &str) {
    let masked = mask(src);
    assert_eq!(
        masked.len(),
        src.len(),
        "mask must preserve byte length for {src:?}"
    );
    assert_eq!(
        masked.matches('\n').count(),
        src.matches('\n').count(),
        "mask must preserve newlines for {src:?}"
    );
}

fn findings(src: &str) -> Vec<String> {
    scan_source("masker.rs", src, &Config::default())
        .into_iter()
        .map(|finding| format!("{}:{}", finding.rule_id, finding.line))
        .collect()
}

#[test]
fn raw_string_with_embedded_quote_is_masked() {
    let src = r##"let s = r#"text " unsafe { todo!() } "#;"##;
    assert_invariants(src);
    assert!(
        findings(src).is_empty(),
        "raw string contents leaked: {:?}",
        findings(src)
    );
}

#[test]
fn raw_string_with_multiple_hashes_is_masked() {
    let src = r####"let s = r##"a " b "# still inside"##;"####;
    assert_invariants(src);
    assert!(findings(src).is_empty(), "raw string leaked");
}

#[test]
fn byte_strings_and_byte_raw_strings_scan_clean() {
    for src in [
        r#"let s = b"unsafe { todo!() }";"#,
        r##"let s = br#"unsafe { todo!() } "#;"##,
    ] {
        assert_invariants(src);
        assert!(findings(src).is_empty(), "byte string leaked: {src}");
    }
}

#[test]
fn unicode_and_escaped_char_literals_are_masked() {
    for src in [
        r"let c = '\u{1F600}';",
        r"let q = '\'';",
        r"let n = '\n';",
        r"let h = '\x41';",
    ] {
        assert_invariants(src);
        assert!(findings(src).is_empty(), "char literal leaked: {src}");
    }

    let masked = mask(r"let c = '\u{1F600}';");
    assert!(
        !masked.contains("1F600"),
        "unicode escape not masked: {masked}"
    );
}

#[test]
fn lifetimes_are_not_treated_as_char_literals() {
    let src = "fn f<'a>(x: &'a str) -> &'a str { x }";
    assert_invariants(src);
    let masked = mask(src);
    assert_eq!(masked, src, "lifetimes must be left untouched");
}

#[test]
fn multibyte_char_literal_is_masked() {
    let src = "let c = 'é';";
    assert_invariants(src);
    let masked = mask(src);
    assert!(!masked.contains('é'), "multibyte char not masked: {masked}");
}
