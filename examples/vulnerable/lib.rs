//! Example contract with several issues, used to demonstrate soroban-guard.
//!
//! Run: `soroban-guard examples/vulnerable`
//!
//! Do not deploy this. Each comment marks the kind of problem the linter is
//! designed to catch.

#![no_std]
use soroban_sdk::{contract, contractimpl, Address, Env};

#[contract]
pub struct VulnerableToken;

#[contractimpl]
impl VulnerableToken {
    // SG001: mutates storage without require_auth.
    pub fn init(env: Env, admin: Address, supply: i128) {
        env.storage().instance().set(&"admin", &admin);
        env.storage().instance().set(&"supply", &supply);
    }

    pub fn mint(env: Env, to: Address, amount: i128) {
        // SG003: unwrap can panic.
        let supply: i128 = env.storage().instance().get(&"supply").unwrap();
        // SG002: unchecked arithmetic.
        let total = supply + amount;
        // SG005: storage written without extend_ttl.
        env.storage().instance().set(&"supply", &total);
        env.storage().instance().set(&to, &amount);
    }
}

// SG006: unsafe block.
pub fn helper(value: u64) -> u64 {
    let result = value * 2;
    unsafe {
        let _ = result;
    }
    result
}
