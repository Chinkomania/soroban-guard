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

## Scope

`soroban-guard` is a static analysis tool. A "finding" is a heuristic hint, not
a proof of a vulnerability, and the absence of findings is not proof of safety.
Do not rely on it as the only security review of a contract.
