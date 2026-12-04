use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::SourceFile;

const OPERATORS: [&str; 3] = [" + ", " - ", " * "];
const SAFE_MARKERS: [&str; 3] = ["checked_", "saturating_", "wrapping_"];

/// SG002 - integer arithmetic using bare operators instead of the checked or
/// saturating variants, which can overflow and trap the contract.
pub struct UncheckedArithmetic;

impl Rule for UncheckedArithmetic {
    fn id(&self) -> &'static str {
        "SG002"
    }

    fn title(&self) -> &'static str {
        "Unchecked arithmetic in contract code"
    }

    fn check(&self, file: &SourceFile, out: &mut Vec<Finding>) {
        let mut offset = 0usize;

        for line in file.masked.split_inclusive('\n') {
            let safe = SAFE_MARKERS.iter().any(|marker| line.contains(marker));
            if safe {
                offset += line.len();
                continue;
            }
            if let Some((pos, op)) = first_operator(line) {
                let index = offset + pos + 1;
                out.push(make_finding(
                    file,
                    self.id(),
                    self.title(),
                    Severity::Medium,
                    index,
                    format!(
                        "Arithmetic using `{}` is not overflow-checked; use checked_* or saturating_* variants",
                        op.trim()
                    ),
                ));
            }
            offset += line.len();
        }
    }
}

fn first_operator(line: &str) -> Option<(usize, &'static str)> {
    let mut best: Option<(usize, &'static str)> = None;
    for op in OPERATORS {
        if let Some(pos) = line.find(op) {
            if best.map(|(p, _)| pos < p).unwrap_or(true) {
                best = Some((pos, op));
            }
        }
    }
    best
}
