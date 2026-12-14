//! The `self-test` command.

use clap::Args;
use x402_testkit::{run_self_test, CaseResult};

use crate::output::Format;

/// Flags of `self-test`.
#[derive(Debug, Args)]
pub struct SelfTestArgs {
    /// `text` (default) or `json`; `markdown` is rendered as text.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,
}

/// Plain-text rendering of the cases.
pub fn render_text(cases: &[CaseResult]) -> String {
    let mut out = String::from("kite-x402-compat self-test: the active checks must pass on controls and fail on built-to-fail servers\n\n");
    for c in cases {
        let mark = if c.ok { "ok  " } else { "FAIL" };
        let promise = if c.expected.is_empty() {
            "all checks pass".to_owned()
        } else {
            c.expected.join(", ")
        };
        out.push_str(&format!("  {mark} {}  ->  {promise}\n", c.name));
        if !c.ok {
            out.push_str(&format!(
                "       observed: {}\n",
                if c.observed.is_empty() {
                    "all checks pass".to_owned()
                } else {
                    c.observed.join(", ")
                }
            ));
        }
    }
    let ok = cases.iter().filter(|c| c.ok).count();
    out.push_str(&format!(
        "\n{} cases: {ok} ok, {} failed\n",
        cases.len(),
        cases.len() - ok
    ));
    out
}

/// Runs the matrix; exit code 0 when every case behaves as promised, else 1.
pub async fn run(a: &SelfTestArgs) -> Result<i32, String> {
    let cases = run_self_test().await;
    let ok = cases.iter().all(|c| c.ok);
    match a.format {
        Format::Json => {
            let v = serde_json::json!({"cases": cases, "total": cases.len(), "ok": cases.iter().filter(|c| c.ok).count()});
            println!(
                "{}",
                serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?
            );
        }
        _ => print!("{}", render_text(&cases)),
    }
    Ok(i32::from(!ok))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case(ok: bool) -> CaseResult {
        CaseResult {
            name: "x".into(),
            expected: vec!["OPT-014 FAIL".into()],
            observed: if ok {
                vec!["OPT-014 FAIL".into()]
            } else {
                vec![]
            },
            ok,
        }
    }

    #[test]
    fn text_marks_failures_and_shows_what_was_observed() {
        let t = render_text(&[case(true), case(false)]);
        assert!(t.contains("ok   x  ->  OPT-014 FAIL"));
        assert!(t.contains("FAIL x") && t.contains("observed: all checks pass"));
        assert!(t.contains("2 cases: 1 ok, 1 failed"));
    }
}
