use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

const PAYMENT_WORDS: [&str; 6] = [
    "transfer",
    "send",
    "payout",
    "withdraw",
    "distribute",
    "remit",
];

/// SG102 – a payment/transfer call whose recipient is a hardcoded Stellar
/// address literal. Legitimate contracts almost always take the recipient as a
/// parameter; a baked-in address is a classic "drain to attacker" pattern.
pub struct HardcodedRecipient;

impl Rule for HardcodedRecipient {
    fn id(&self) -> &'static str {
        "SG102"
    }

    fn title(&self) -> &'static str {
        "Hardcoded recipient in a transfer"
    }

    fn check(&self, file: &SourceFile, out: &mut Vec<Finding>) {
        let original_lines: Vec<&str> = file.original.split_inclusive('\n').collect();
        let masked_lines: Vec<&str> = file.masked.split_inclusive('\n').collect();
        let mut offset = 0usize;

        for (original, masked) in original_lines.iter().zip(masked_lines.iter()) {
            let lower = masked.to_ascii_lowercase();
            let payment = PAYMENT_WORDS.iter().any(|word| lower.contains(word));
            if payment {
                if let Some(pos) = find_g_address(original) {
                    let index = offset + pos;
                    out.push(make_finding(
                        file,
                        self.id(),
                        self.title(),
                        Severity::High,
                        index,
                        "Transfer line uses a hardcoded Stellar address; verify it is not an attacker-controlled recipient"
                            .to_string(),
                    ));
                }
            }
            offset += original.len();
        }
    }
}

fn is_base32(byte: u8) -> bool {
    byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte)
}

fn find_g_address(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if bytes[i] == b'G' {
            let mut j = i;
            while j < len && is_base32(bytes[j]) {
                j += 1;
            }
            if j - i >= 56 {
                return Some(i);
            }
            i = if j > i { j } else { i + 1 };
        } else {
            i += 1;
        }
    }
    None
}
