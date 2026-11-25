use std::fmt::Write as _;

use crate::model::{Report, Status};

fn header_line(r: &Report) -> String {
    let mut s = format!("{} {} - {}", r.tool.name, r.tool.version, r.target.kind);
    if !r.target.url.is_empty() {
        let _ = write!(s, " {}", r.target.url);
    }
    if let Some(p) = &r.profile {
        let _ = write!(s, " (profile: {p})");
    }
    s
}

fn summary_line(r: &Report) -> String {
    let s = r.summary;
    format!(
        "{} checks: {} passed, {} failed, {} warnings, {} skipped, {} errors ({} ms)",
        s.total, s.pass, s.fail, s.warn, s.skip, s.error, r.duration_ms
    )
}

/// Plain-text view for terminals, grouped by category. Failing and erroring
/// checks list their detail lines; passing ones stay on one line.
pub fn render_text(r: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}\n", header_line(r));
    let mut current: Option<&str> = None;
    for t in &r.results {
        if current != Some(t.category.as_str()) {
            if current.is_some() {
                out.push('\n');
            }
            let _ = writeln!(out, "[{}]", t.category);
            current = Some(t.category.as_str());
        }
        let _ = writeln!(out, "  {:<5} {:<9} {}", t.status.as_str(), t.id, t.name);
        let show = matches!(
            t.status,
            Status::Fail | Status::Warn | Status::Error | Status::Skip
        );
        if show && !t.message.is_empty() {
            let _ = writeln!(out, "        {}", t.message);
        }
        if matches!(t.status, Status::Fail | Status::Warn | Status::Error) && t.details.len() > 1 {
            for d in &t.details {
                let _ = writeln!(out, "          - {d}");
            }
        }
    }
    let _ = write!(out, "\n{}\n", summary_line(r));
    out
}

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// Markdown view, suitable for a GitHub job summary.
pub fn render_markdown(r: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "## {}\n", header_line(r));
    let _ = writeln!(out, "{}\n", summary_line(r));
    let _ = writeln!(out, "| Status | ID | Check | Level | Result |");
    let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
    for t in &r.results {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            t.status.as_str(),
            t.id,
            md_cell(&t.name),
            t.level,
            md_cell(&t.message)
        );
    }
    let problems: Vec<_> = r
        .results
        .iter()
        .filter(|t| {
            matches!(t.status, Status::Fail | Status::Warn | Status::Error) && !t.details.is_empty()
        })
        .collect();
    if !problems.is_empty() {
        let _ = writeln!(out, "\n### Details\n");
        for t in problems {
            let _ = writeln!(
                out,
                "**{} {}** ({}, {})",
                t.id,
                t.name,
                t.status.as_str(),
                t.spec_ref
            );
            for d in &t.details {
                let _ = writeln!(out, "- {}", md_cell(d));
            }
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ReportBuilder, TestResult};
    use x402_core::catalog::lookup;
    use x402_core::finding::Finding;

    fn sample() -> Report {
        let mut b = ReportBuilder::new("resource", "https://api.example/paid")
            .profile("kite-testnet")
            .started_at("2026-11-19T00:00:00Z");
        b.push(TestResult::pass(lookup("HTTP-001").unwrap(), "got 402"));
        let fs = vec![
            Finding::error("SCH-005", "accepts[0].network", "\"base\" is not CAIP-2"),
            Finding::error("SCH-005", "accepts[1].network", "\"x\" is not CAIP-2"),
        ];
        b.push(TestResult::from_findings(
            lookup("SCH-005").unwrap(),
            &fs,
            "ok",
        ));
        b.push(TestResult::skip(
            lookup("CORS-001").unwrap(),
            "--cors not given",
        ));
        b.finish(12)
    }

    #[test]
    fn text_groups_by_category_and_lists_details_of_problems() {
        let t = render_text(&sample());
        assert!(t.starts_with("kite-x402-compat "), "{t}");
        assert!(t.contains("(profile: kite-testnet)"));
        assert!(t.contains("[HTTP transport]") && t.contains("[Schema validation]"));
        assert!(t.contains("PASS  HTTP-001"));
        assert!(t.contains("FAIL  SCH-005"));
        assert!(t.contains("- accepts[1].network: \"x\" is not CAIP-2"));
        assert!(t.contains("SKIP  CORS-001") && t.contains("--cors not given"));
        assert!(
            t.contains("3 checks: 1 passed, 1 failed, 0 warnings, 1 skipped, 0 errors (12 ms)"),
            "{t}"
        );
        // passing check stays on one line
        assert!(!t.contains("got 402"));
    }

    #[test]
    fn markdown_has_table_and_details_with_escaped_pipes() {
        let mut r = sample();
        r.results[0].message = "a|b".into();
        let m = render_markdown(&r);
        assert!(m.contains("| Status | ID | Check | Level | Result |"));
        assert!(m.contains("a\\|b"));
        assert!(m.contains("### Details") && m.contains("**SCH-005"));
        assert!(m.contains("- accepts[0].network:"));
    }

    #[test]
    fn no_details_section_when_nothing_failed() {
        let mut b = ReportBuilder::new("inspect", "f.b64").started_at("2026-11-19T00:00:00Z");
        b.push(TestResult::pass(lookup("HDR-001").unwrap(), "ok"));
        assert!(!render_markdown(&b.finish(0)).contains("### Details"));
    }
}
