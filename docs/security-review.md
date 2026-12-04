# Security review: soroban-guard

**Status:** internal, author-side review. Prepared by the project maintainer with
AI assistance on 2026-12-04 against commit `106c51c` plus the hardening in
`[Unreleased]`.

> **This is not an independent audit.** The reviewer is involved in authoring
> the code, so findings may share the author's blind spots. It is published to
> make the threat model explicit and to document what was checked and fixed. For
> the Drips/Wave submission and for any use of this tool as a security
> boundary, an external review is still recommended. A checklist for that
> reviewer is at the end of this document.

## Scope

In scope:

- `src/main.rs` (CLI, argument parsing, filesystem walking, baselines)
- `src/scanner.rs` (masking, function discovery, position mapping)
- `src/report.rs` (text, JSON, SARIF rendering)
- `src/rules/*` (all rules) and `src/lib.rs`

Out of scope:

- Correctness/recall of the security rules (whether a given finding is a true
  positive) — that is tracked per-rule in `docs/RULES.md` and the issue tracker.
- The Rust compiler, standard library, and Cargo toolchain.
- GitHub Actions workflows and release infrastructure.
- The security of contracts scanned with the tool.

## Threat model

**Assets.** The developer workstation or CI runner that executes the scanner,
and the integrity of the findings it produces.

**Adversary.** Someone who can convince a developer or CI job to run
`soroban-guard` over a hostile repository, or who can contribute hostile source
to a scanned repository. The adversary controls file contents, file names, and
the directory layout, and may control a baseline file.

**Goal of the adversary.** Make the tool crash or hang; exhaust memory or disk;
execute code; inject terminal escape sequences into a developer's terminal;
or cause the scan to read files outside the requested tree.

**Trust boundaries.** Scanned source, file names, and directory layout are
**untrusted**. CLI arguments and baseline files are **semi-trusted** (supplied
by the operator). The tool itself is trusted only to the extent it is reviewed.

**Assumptions.** The tool runs locally or in CI, has no network access, has no
third-party dependencies, and does not execute scanned code.

## Methodology

Manual review of every module, data-flow tracing from untrusted input to
output, and adversarial testing. The review was not formal: no symbolic
execution, no exhaustive fuzzing (fuzzing is tracked in issue #36), and no
independent reviewer.

## Findings

| ID | Severity | Status | Summary |
|----|----------|--------|---------|
| SG-SEC-01 | Medium | Fixed | Symlink cycles and out-of-tree traversal in directory walking |
| SG-SEC-02 | Medium | Fixed | Unbounded file read allowed memory exhaustion |
| SG-SEC-03 | Medium | Fixed | Terminal escape-sequence injection via text output |
| SG-SEC-04 | Low | Mitigated | Worst-case superlinear masking/scanning on adversarial input |
| SG-SEC-05 | Low | Mitigated | Integer overflow of brace depth on pathological files |
| SG-SEC-06 | Informational | Fixed | No machine-enforced ban on `unsafe` |
| SG-SEC-07 | Low | Accepted | Masker silently falls back to unmasked source |
| SG-SEC-08 | Informational | Accepted | `--exclude` uses substring matching, not path components |

### SG-SEC-01 — Symlink cycles and out-of-tree traversal

**Attack.** The original walker used `Path::is_dir()`, which follows symlinks,
and recursed. A symlink pointing to an ancestor (or to `/` / `C:\`) causes
unbounded recursion, a stack overflow, or a scan of files outside the requested
tree. Windows junctions and reparse points can produce the same effect.

**Fix.** Directory walking is now iterative (explicit stack, so deep trees
cannot exhaust the call stack), uses `symlink_metadata` so symlinks are not
followed, skips links with a warning, and de-duplicates directories by
canonical path to stop repeated visits.

**Verification.** `src/main.rs` `collect_files`; existing CLI tests exercise
directory scanning. The external reviewer should confirm behavior for Windows
junctions/reparse points (see checklist).

### SG-SEC-02 — Unbounded file read

**Attack.** A multi-gigabyte `.rs` file (or a sparse/loopback file) is read
entirely with `read_to_string`, exhausting memory and taking the CI job down.

**Fix.** `--max-file-bytes` (default `2097152`, 2 MiB) skips larger files with a
warning; `--strict` turns the skip into exit code 2. The check uses file
metadata before reading.

**Verification.** `tests/cli.rs::oversized_file_is_skipped_unless_strict`.

### SG-SEC-03 — Terminal escape-sequence injection

**Attack.** Text output printed file paths, messages, and source snippets
verbatim. Scanned source can contain ESC (`0x1B`) or C1 control characters
(`0x80`–`0x9F`, e.g. CSI `0x9B`) inside a string or comment that later appears
in a snippet, allowing an attacker to move the cursor, rewrite output, or abuse
terminal features when the developer runs the tool.

**Fix.** Text output passes paths, messages, and snippets through `sanitize`,
which preserves tabs and replaces every other Unicode `Cc` control character
with U+FFFD. JSON and SARIF escaping now covers the full control range, not
just C0.

**Verification.** `src/report.rs` unit tests
`text_output_strips_terminal_escape_sequences` and
`json_and_sarif_escape_c1_controls`.

### SG-SEC-04 — Worst-case superlinear scanning

**Attack.** Crafted input can make raw-string detection and position mapping
rescan regions, giving quadratic behavior and a local CPU denial of service.

**Mitigation.** The 2 MiB default file cap bounds the input size, so even
quadratic work stays small. This is a mitigation, not a proof.

**Follow-up.** Coverage-guided fuzzing of `mask`, `scan_source`, and the
reporters is tracked in issue #36.

### SG-SEC-05 — Integer overflow of brace depth

**Attack.** `find_matching` tracks brace depth in `i32`. A file with more than
`i32::MAX` unmatched `{` bytes could overflow (panic in debug, wrap in release).
Reaching this requires a multi-gigabyte file.

**Mitigation.** The size cap makes the precondition unreachable in the default
configuration.

### SG-SEC-06 — No machine-enforced `unsafe` ban

**Finding.** The project avoided `unsafe`, but nothing prevented a future change
from adding it.

**Fix.** `#![forbid(unsafe_code)]` is set in both `src/lib.rs` and
`src/main.rs`, so `unsafe` fails to compile.

### SG-SEC-07 — Masker UTF-8 fallback (accepted)

**Finding.** `mask` falls back to the original, unmasked source if the masked
bytes are not valid UTF-8. This cannot corrupt memory or execute code; it can
only cause false positives or false negatives for that file.

**Decision.** Accepted. A future change could return a `Result` instead, but it
is not security-relevant.

### SG-SEC-08 — Substring `--exclude` (accepted)

**Finding.** `--exclude` matches any path whose normalised string contains the
substring, so `--exclude src` also excludes `src_vendor`. This is operator
input, not attacker input, and over-excluding is visible (fewer findings).

**Decision.** Accepted and documented; no security impact.

## Positive properties

- Zero third-party dependencies and no build scripts or proc macros, so the
  supply chain is just the Rust toolchain.
- `#![forbid(unsafe_code)]`.
- No network access, no subprocess execution, and scanned code is never
  compiled or run.
- Read-only except when `--write-baseline` is explicitly requested.
- Deterministic output; findings are sorted.
- Default file-size cap, no symlink following, and sanitized terminal output.

## Residual risk

- The size cap can be raised by the operator; scanning very large files then
  reintroduces memory pressure by design.
- Superlinear behavior on pathological input remains possible within the cap
  until fuzzing and any resulting algorithm changes land (#36).
- Rules are heuristics: false positives and false negatives are expected. The
  absence of findings is not proof that a contract is safe.
- No independent review has been performed. Toolchain trust (rustc, cargo) is
  assumed.

## Independent-review checklist

A genuinely independent reviewer should, at minimum:

1. Fuzz `mask`, `char_literal_end`, `raw_string_end`, `find_matching`,
   `find_functions`, and the three reporters with `cargo-fuzz` (see #36) and
   confirm no panics and bounded time/memory.
2. Confirm byte offsets are preserved between `original` and `masked`, including
   for raw strings, byte strings, nested block comments, and multibyte/Unicode
   char literals.
3. Verify that directory traversal cannot leave the requested root via symlinks,
   Windows junctions/reparse points, hard links, or `..` components, and that
   canonical-path de-duplication cannot itself be bypassed.
4. Review argument parsing for confusing/ambiguous inputs (e.g. `--format`
   consumed as a path, repeated flags) and confirm the failure modes are safe.
5. Confirm text, JSON, and SARIF output cannot be broken or injected by hostile
   file names, messages, or snippets, on all supported platforms.
6. Review the size-limit and strict-mode interaction and confirm exit codes are
   documented and consistent.
7. Re-check the rule set for regex/string search complexity and for rules that
   read `original` rather than `masked` (SG004, SG106) to ensure they cannot be
   tricked into pathological work.

## Reproduce this review

```bash
cargo fmt --all -- --check
cargo test --offline --all
cargo run -- tests/fixtures --format text --fail-on none
cargo run -- tests/fixtures --format json --fail-on none
cargo run -- tests/fixtures --format sarif --fail-on none
```
