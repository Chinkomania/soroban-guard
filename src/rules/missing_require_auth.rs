use crate::model::{Finding, Severity};
use crate::rules::{make_finding, Rule};
use crate::scanner::{find_byte, find_functions, find_matching, SourceFile};

const CONTRACT_IMPL: &str = "#[contractimpl]";

/// SG001 - a public contract entry point writes to storage but never calls
/// `require_auth` in its body, so any caller could mutate state.
pub struct MissingRequireAuth;

impl Rule for MissingRequireAuth {
    fn id(&self) -> &'static str {
        "SG001"
    }

    fn title(&self) -> &'static str {
        "State-changing contract function without require_auth"
    }

    fn check(&self, file: &SourceFile, out: &mut Vec<Finding>) {
        let masked = &file.masked;
        let mut search = 0usize;

        while let Some(rel) = masked[search..].find(CONTRACT_IMPL) {
            let attr_index = search + rel;
            let after = attr_index + CONTRACT_IMPL.len();

            let Some(open) = find_byte(masked, after, masked.len(), b'{') else {
                search = after;
                continue;
            };
            let Some(close) = find_matching(masked, open) else {
                search = after;
                continue;
            };

            for func in find_functions(masked, open + 1, close) {
                if !func.is_public {
                    continue;
                }
                let body = &masked[func.body_open..func.body_close];
                let mutates = body.contains(".set(") || body.contains(".remove(");
                if !mutates || body.contains("require_auth") {
                    continue;
                }
                out.push(make_finding(
                    file,
                    self.id(),
                    self.title(),
                    Severity::High,
                    func.name_index,
                    format!(
                        "`{}` writes to contract storage but no require_auth call was found in its body",
                        func.name
                    ),
                ));
            }

            search = close + 1;
        }
    }
}
