# Rules reference

Every rule has a stable identifier (`SGxxx`), a default severity, and a short
description. Rules can be disabled with `--disable SGxxx,SGyyy`.

The linter analyses the *masked* source (comments and string literals blanked),
so examples below show the code shape that triggers each rule.

---

## SG001 - State-changing contract function without `require_auth` (High)

A public function inside a `#[contractimpl]` block writes to storage
(`.set(` / `.remove(`) but never calls `require_auth` in its own body. Any
caller could mutate state.

**Triggers**

```rust
#[contractimpl]
impl Token {
    pub fn set_admin(env: Env, admin: Address) {
        env.storage().instance().set(&"admin", &admin); // no auth
    }
}
```

**Fix** - call `admin.require_auth()` before the write.

> Heuristic: authorization performed indirectly through helper functions is not
> yet followed. See the tracking issue for cross-function analysis.

---

## SG002 - Unchecked arithmetic in contract code (Medium)

Integer arithmetic using bare `+`, `-`, or `*` without a `checked_`,
`saturating_`, or `wrapping_` variant. In release builds this can overflow.

**Triggers**

```rust
let total = supply + amount;
```

**Fix** - `supply.checked_add(amount)` and handle the `None` case.

---

## SG003 - Unconditional panic in contract code (Medium)

`.unwrap(`, `.expect(`, `panic!`, `assert!`, `assert_eq!`, `assert_ne!`, or
`unreachable!`. When reachable from untrusted input these become a DoS vector.

**Fix** - validate input and return a `Result`.

---

## SG004 - Hardcoded key material in source (High / Medium)

String literals that look like a Stellar secret seed (56-char base32 starting
with `S`, **High**), a Stellar public key (`G.`, **Medium**), or a 64-char hex
key/hash (**Medium**).

**Fix** - load keys from configuration or the environment, never the source.

---

## SG005 - Storage written without extending TTL (Medium)

A file writes storage (`.set(` / `.remove(`) and uses `storage()` but never
calls `extend_ttl(`. Soroban storage entries expire; state can be lost.

**Fix** - call `extend_ttl` after writes, or on `instance()`/`persistent()`.

---

## SG006 - Unsafe code in contract (High)

`unsafe {`, `unsafe fn`, `unsafe impl`, or `unsafe trait`. Soroban contracts
rarely need `unsafe`; it bypasses Rust's memory-safety guarantees.

**Fix** - remove it, or isolate and document why it is sound.

---

## SG007 - Unfinished code in contract (Low)

`todo!` or `unimplemented!` left in shipping code.

**Fix** - implement the code path before deploying.
