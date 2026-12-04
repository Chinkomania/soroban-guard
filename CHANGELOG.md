# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-04

### Added

- Initial release of `soroban-guard`, a dependency-free static security linter
  for Soroban smart contracts.
- Rules SG001-SG007: missing `require_auth`, unchecked arithmetic, panic-prone
  code, hardcoded key material, missing TTL extension, `unsafe`, and unfinished
  code.
- CLI with recursive directory scanning, `--format text|json`,
  `--fail-on <level>`, and `--disable <ids>`.
- Fixture-driven test-suite and continuous integration.
