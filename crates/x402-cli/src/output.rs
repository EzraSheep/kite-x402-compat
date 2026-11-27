//! Report output: stdout or a file, in one of three formats.

use std::path::Path;

use clap::ValueEnum;
use x402_report::{render_markdown, render_text, Report};

/// Report formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// Human-readable text.
    Text,
    /// Stable machine-readable JSON.
    Json,
    /// Markdown (GitHub job summaries).
    Markdown,
}

/// Renders `report` in `format`.
pub fn render(report: &Report, format: Format) -> String {
    match format {
        Format::Text => render_text(report),
        Format::Json => {
            let mut s = report.to_json();
            s.push('\n');
            s
        }
        Format::Markdown => render_markdown(report),
    }
}

/// Writes the report to `path`, or to stdout when there is none. When a file
/// is written, a one-line summary goes to stderr so CI logs still show it.
pub fn emit(report: &Report, format: Format, path: Option<&Path>) -> Result<(), String> {
    let text = render(report, format);
    match path {
        None => {
            print!("{text}");
            Ok(())
        }
        Some(p) => {
            std::fs::write(p, text).map_err(|e| format!("cannot write {}: {e}", p.display()))?;
            let s = report.summary;
            eprintln!(
                "{} checks: {} passed, {} failed, {} warnings, {} skipped, {} errors; report written to {}",
                s.total, s.pass, s.fail, s.warn, s.skip, s.error, p.display()
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x402_report::ReportBuilder;

    #[test]
    fn json_output_is_parseable_and_ends_with_a_newline() {
        let r = ReportBuilder::new("inspect", "f").finish(0);
        let s = render(&r, Format::Json);
        assert!(s.ends_with('\n'));
        assert_eq!(Report::from_json(&s).unwrap(), r);
    }

    #[test]
    fn writing_to_an_unwritable_path_is_an_error() {
        let r = ReportBuilder::new("inspect", "f").finish(0);
        let err = emit(
            &r,
            Format::Text,
            Some(Path::new("/nonexistent-dir/x/report.txt")),
        )
        .unwrap_err();
        assert!(err.contains("cannot write"));
    }
}
