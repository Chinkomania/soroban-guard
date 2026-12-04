use crate::model::{Finding, Severity};
use crate::scanner::SourceFile;

pub mod encoded_payload;
pub mod external_io;
pub mod hardcoded_recipient;
pub mod hardcoded_secret;
pub mod missing_require_auth;
pub mod missing_ttl;
pub mod obfuscation;
pub mod panic_on_input;
pub mod suspicious_unicode;
pub mod suspicious_upgrade;
pub mod todo_unimplemented;
pub mod unchecked_arithmetic;
pub mod unsafe_block;

/// A static analysis rule.
pub trait Rule {
    fn id(&self) -> &'static str;
    fn title(&self) -> &'static str;
    fn check(&self, file: &SourceFile, out: &mut Vec<Finding>);
}

/// All rules, in stable identifier order.
pub fn registry() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(missing_require_auth::MissingRequireAuth),
        Box::new(unchecked_arithmetic::UncheckedArithmetic),
        Box::new(panic_on_input::PanicOnInput),
        Box::new(hardcoded_secret::HardcodedSecret),
        Box::new(missing_ttl::MissingTtl),
        Box::new(unsafe_block::UnsafeBlock),
        Box::new(todo_unimplemented::TodoUnimplemented),
        Box::new(suspicious_upgrade::SuspiciousUpgrade),
        Box::new(hardcoded_recipient::HardcodedRecipient),
        Box::new(obfuscation::Obfuscation),
        Box::new(external_io::ExternalIo),
        Box::new(suspicious_unicode::SuspiciousUnicode),
        Box::new(encoded_payload::EncodedPayload),
    ]
}

/// Build a [`Finding`] at a byte index of the source file.
pub fn make_finding(
    file: &SourceFile,
    rule_id: &'static str,
    title: &'static str,
    severity: Severity,
    index: usize,
    message: String,
) -> Finding {
    let (line, column) = file.loc(index);
    Finding {
        rule_id,
        title,
        severity,
        path: file.path.clone(),
        line,
        column,
        message,
        snippet: file.line_text(line),
    }
}
