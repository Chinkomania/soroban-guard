use crate::model::{Finding, Severity};

fn counts(findings: &[Finding]) -> (usize, usize, usize) {
    let mut high = 0;
    let mut medium = 0;
    let mut low = 0;
    for finding in findings {
        match finding.severity {
            Severity::High => high += 1,
            Severity::Medium => medium += 1,
            Severity::Low => low += 1,
        }
    }
    (high, medium, low)
}

/// Human-readable report.
pub fn render_text(findings: &[Finding]) -> String {
    let mut out = String::new();

    for finding in findings {
        out.push_str(&format!(
            "{}:{}:{}  {:<6}  [{}] {}\n",
            finding.path,
            finding.line,
            finding.column,
            finding.severity.as_str(),
            finding.rule_id,
            finding.message
        ));
        let snippet = finding.snippet.trim();
        if !snippet.is_empty() {
            out.push_str(&format!("    | {snippet}\n"));
        }
    }

    let (high, medium, low) = counts(findings);
    out.push_str(&format!(
        "\n{} finding(s): {} high, {} medium, {} low\n",
        findings.len(),
        high,
        medium,
        low
    ));
    out
}

/// Machine-readable JSON report with a summary object.
pub fn render_json(findings: &[Finding]) -> String {
    let items: Vec<String> = findings
        .iter()
        .map(|finding| {
            format!(
                "{{\"rule\":\"{}\",\"title\":\"{}\",\"severity\":\"{}\",\"path\":\"{}\",\"line\":{},\"column\":{},\"message\":\"{}\"}}",
                escape(finding.rule_id),
                escape(finding.title),
                finding.severity.as_str(),
                escape(&finding.path),
                finding.line,
                finding.column,
                escape(&finding.message)
            )
        })
        .collect();

    let (high, medium, low) = counts(findings);
    format!(
        "{{\"summary\":{{\"total\":{},\"high\":{},\"medium\":{},\"low\":{}}},\"findings\":[{}]}}",
        findings.len(),
        high,
        medium,
        low,
        items.join(",")
    )
}

const INFO_URI: &str = "https://github.com/Steller-Base/soroban-guard";

fn level_for(severity: Severity) -> &'static str {
    match severity {
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// SARIF 2.1.0 report for GitHub code scanning and other consumers.
pub fn render_sarif(findings: &[Finding]) -> String {
    use std::collections::BTreeMap;
    let mut rule_map: BTreeMap<&str, (&str, Severity)> = BTreeMap::new();
    for finding in findings {
        rule_map
            .entry(finding.rule_id)
            .or_insert((finding.title, finding.severity));
    }

    let rules: Vec<String> = rule_map
        .iter()
        .map(|(id, (title, severity))| {
            format!(
                "{{\"id\":\"{}\",\"name\":\"{}\",\"shortDescription\":{{\"text\":\"{}\"}},\"helpUri\":\"{}/blob/main/docs/RULES.md\",\"defaultConfiguration\":{{\"level\":\"{}\"}}}}",
                escape(id),
                escape(title),
                escape(title),
                INFO_URI,
                level_for(*severity)
            )
        })
        .collect();

    let results: Vec<String> = findings
        .iter()
        .map(|finding| {
            format!(
                "{{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{},\"startColumn\":{}}}}}}}]}}",
                escape(finding.rule_id),
                level_for(finding.severity),
                escape(&finding.message),
                escape(&finding.path),
                finding.line,
                finding.column
            )
        })
        .collect();

    format!(
        "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"soroban-guard\",\"informationUri\":\"{}\",\"version\":\"{}\",\"rules\":[{}]}}}},\"results\":[{}]}}]}}",
        INFO_URI,
        env!("CARGO_PKG_VERSION"),
        rules.join(","),
        results.join(",")
    )
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
