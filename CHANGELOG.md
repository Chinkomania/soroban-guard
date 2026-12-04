# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Malware / suspicious-intent rules:
  - SG101 contract can replace its own WASM
  - SG102 hardcoded recipient in a transfer
  - SG103 obfuscation primitives
  - SG104 external I/O in contract code
  - SG105 non-ASCII character in code
  - SG106 long encoded string literal
- `tests/fixtures/malicious_contract.rs` and integration coverage for SG101-SG106.
- SARIF 2.1.0 output via `--format sarif`.
- `--list-rules` to print the rule catalog with default severities.
- `--exclude <path>` to skip vendored or generated directories.
- Baseline support: `--write-baseline <file>` and `--baseline <file>`.
- Clean and vulnerable example contracts under `examples/`.
- Docker image, composite GitHub Action, and pre-commit hooks.
- `deny.toml`, `rustfmt.toml`, and `clippy.toml` configuration.
- Robustness tests that feed adversarial and pseudo-random input to the scanner.
- Coverage (`cargo-llvm-cov`) and tag-driven release workflows.
- CLI end-to-end tests exercising the compiled binary.
- `GOVERNANCE.md` and `CONTRIBUTORS.md`.

### Security

- Documented an internal threat model and code review in
  `docs/security-review.md` (author-side, not an independent audit).
- Enforced `#![forbid(unsafe_code)]` across the library and binary.
- Directory walking no longer follows symlinks or revisits directories, which
  prevents symlink cycles and scanning outside the requested tree, and uses an
  explicit stack to avoid call-stack exhaustion on deep trees.
- Files larger than `--max-file-bytes` (default 2 MiB) are skipped with a
  warning; `--strict` turns this into an error. This bounds memory and CPU use
  on hostile input.
- Text output sanitizes control characters (including ESC/C1) from paths,
  messages, and snippets, and JSON/SARIF now escape the full Unicode control
  range, preventing terminal escape-sequence injection.

### Fixed

- A single non-UTF-8 or unreadable file no longer aborts a directory scan: it is
  skipped with a warning and the rest of the tree is still scanned. `--strict`
  restores the old fail-fast behaviour (exit 2).
- SG002 now detects arithmetic operators without surrounding spaces (`a+b`)
  while skipping compound assignments, arrows, comparisons, and ranges.
- The source masker now skips raw strings (`r#"..."#`, `br#"..."#`) and
  Unicode/escaped char literals, so rules no longer fire on literal contents.
- SARIF output now uses relative, forward-slash, percent-encoded URIs with a
  `%SRCROOT%` base instead of absolute Windows paths.

## [0.1.0] - 2026-12-04

### Added

- Initial release of `soroban-guard`, a dependency-free static security linter
  for Soroban smart contracts.
- Rules SG001–SG007: missing `require_auth`, unchecked arithmetic, panic-prone
  code, hardcoded key material, missing TTL extension, `unsafe`, and unfinished
  code.
- CLI with recursive directory scanning, `--format text|json`,
  `--fail-on <level>`, and `--disable <ids>`.
- Fixture-driven test-suite and continuous integration.
