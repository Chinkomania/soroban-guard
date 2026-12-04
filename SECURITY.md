# Security Policy

## Reporting a vulnerability

If you find a security vulnerability **in soroban-guard itself** (for example a
false negative that lets a critical issue through, or a crash on untrusted
input), please report it privately rather than opening a public issue.

- Open a private security advisory via the repository's **Security** tab
  ("Report a vulnerability"), or
- Contact the maintainers listed in `Cargo.toml`.

Please include a description, a reproducer (input file + command), and the
version you tested. We aim to acknowledge reports within 72 hours.

## Supported versions

Security fixes are applied to the latest release (currently `0.1.x`). Please
reproduce against the latest `main` or release before reporting.

## Disclosure process

We aim to acknowledge a report within 72 hours, agree on a fix and a coordinated
disclosure date within 7 days for confirmed issues, and credit reporters in the
release notes unless they prefer to remain anonymous. There is no bug bounty.

## Security review

An internal security review of the scanner is documented in
[`docs/security-review.md`](docs/security-review.md). It is an author-side
review, **not** an independent audit; an external review is still recommended
before treating the tool as a security boundary.

## Scope

`soroban-guard` is a static analysis tool. A "finding" is a heuristic hint, not
a proof of a vulnerability, and the absence of findings is not proof of safety.
Do not rely on it as the only security review of a contract.
