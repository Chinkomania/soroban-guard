use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

/// SG101 – a contract that can replace its own WASM bytecode. This is a
/// powerful capability that, if reachable without proper authorization, lets
/// an attacker turn the contract into arbitrary ("malware") behaviour.
pub struct SuspiciousUpgrade;

impl Rule for SuspiciousUpgrade {
    fn id(&self) -> &'static str {
        "SG101"
    }

    fn title(&self) -> &'static str {
        "Contract can replace its own WASM"
    }

    fn check(&self, file: &SourceFile, out: &mut Vec<Finding>) {
        let pattern = "update_current_contract_wasm";
        let mut from = 0usize;
        while let Some(rel) = file.masked[from..].find(pattern) {
            let index = from + rel;
            out.push(make_finding(
                file,
                self.id(),
                self.title(),
                Severity::High,
                index,
                "Contract can upgrade its own WASM; verify the upgrade path is gated by strong authorization"
                    .to_string(),
            ));
            from = index + pattern.len();
        }
    }
}
