use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

/// SG005 – a file that writes contract storage has no `extend_ttl` call, so
/// entries can expire and the contract can unexpectedly lose state.
pub struct MissingTtl;

impl Rule for MissingTtl {
    fn id(&self) -> &'static str {
        "SG005"
    }

    fn title(&self) -> &'static str {
        "Storage written without extending TTL"
    }

    fn check(&self, file: &SourceFile, out: &mut Vec<Finding>) {
        let masked = &file.masked;
        let writes = masked.contains(".set(") || masked.contains(".remove(");
        if !writes || !masked.contains("storage()") {
            return;
        }
        if masked.contains("extend_ttl(") {
            return;
        }
        if let Some(index) = masked.find("storage()") {
            out.push(make_finding(
                file,
                self.id(),
                self.title(),
                Severity::Medium,
                index,
                "Contract storage is written but no extend_ttl call is present; entries may expire"
                    .to_string(),
            ));
        }
    }
}
