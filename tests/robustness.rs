//! Robustness tests: the scanner must never panic on hostile input.
//!
//! These stand in for a fuzzing harness without requiring a nightly toolchain
//! or third-party crates.

use soroban_guard::{scan_source, Config};

fn scan(input: &str) {
    let _ = scan_source("robustness.rs", input, &Config::default());
}

#[test]
fn adversarial_inputs_do_not_panic() {
    let cases = vec![
        String::new(),
        "fn".to_string(),
        "{".repeat(5_000),
        "}".repeat(5_000),
        "{[({[".repeat(1_000),
        "\"unterminated".to_string(),
        "/* unterminated".to_string(),
        "/* nested /* comment */ still */".to_string(),
        "r#\"raw string with } { fn\"#".to_string(),
        "é".repeat(2_000),
        "fn a(){let x=1+2;}".repeat(1_000),
        "#[contractimpl] impl X { pub fn a(env: Env) { env.storage().instance().set(&\"k\",&1); } }"
            .to_string(),
    ];
    for case in cases {
        scan(&case);
    }
}

#[test]
fn pseudo_random_inputs_do_not_panic() {
    let alphabet = b"{}()[]\"'/*#!abcdefghijklmnopqrstuvwxyz0123456789 \n\t";
    let mut state = 0x1234_5678_9abc_def0u64;
    for _ in 0..200 {
        let mut input = String::new();
        for _ in 0..500 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let index = (state >> 33) as usize % alphabet.len();
            input.push(alphabet[index] as char);
        }
        scan(&input);
    }
}
