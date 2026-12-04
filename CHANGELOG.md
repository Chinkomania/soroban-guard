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
