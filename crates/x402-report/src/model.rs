use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use x402_core::catalog::CheckMeta;
use x402_core::finding::{outcome, Finding, Outcome};

use crate::redact::redact;

/// Version of the JSON report layout. Bumped on breaking changes.
pub const SCHEMA_VERSION: u32 = 1;

/// Outcome of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Status {
    /// The implementation behaves as expected.
    Pass,
    /// A confirmed violation of a normative or profile check.
    Fail,
    /// Suspicious, or a violation of a reference/recommended check.
    Warn,
    /// Not applicable or a prerequisite is missing; nothing was concluded.
    Skip,
    /// The tool could not complete the check (network, tooling); no conclusion.
    Error,
}

impl Status {
    /// Upper-case label as used in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail => "FAIL",
            Status::Warn => "WARN",
            Status::Skip => "SKIP",
            Status::Error => "ERROR",
        }
    }
}

/// One line of the report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestResult {
    /// Check ID, e.g. `SCH-004`.
    pub id: String,
    /// Check name.
    pub name: String,
    /// Report grouping, e.g. `Schema validation`.
    pub category: String,
    /// `normative`, `reference`, `recommended` or `profile`.
    pub level: String,
    /// Outcome.
    pub status: Status,
    /// One-line summary of what happened.
    pub message: String,
    /// Per-finding lines (`path: message`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    /// What the rule expects (redacted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<Value>,
    /// What was observed (redacted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual: Option<Value>,
    /// Where the rule comes from.
    pub spec_ref: String,
}

fn category_label(meta: &CheckMeta) -> String {
    serde_json::to_value(meta.category)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

impl TestResult {
    fn base(meta: &CheckMeta, status: Status, message: impl Into<String>) -> Self {
        Self {
            id: meta.id.to_owned(),
            name: meta.name.to_owned(),
            category: category_label(meta),
            level: meta.level.as_str().to_owned(),
            status,
            message: message.into(),
            details: Vec::new(),
            expected: None,
            actual: None,
            spec_ref: meta.spec_ref.to_owned(),
        }
    }

    /// A passing result.
    pub fn pass(meta: &CheckMeta, message: impl Into<String>) -> Self {
        Self::base(meta, Status::Pass, message)
    }

    /// A skipped result with the reason.
    pub fn skip(meta: &CheckMeta, reason: impl Into<String>) -> Self {
        Self::base(meta, Status::Skip, reason)
    }

    /// The tool could not complete the check.
    pub fn error(meta: &CheckMeta, reason: impl Into<String>) -> Self {
        Self::base(meta, Status::Error, reason)
    }

    /// A result with an explicit status.
    pub fn with_status(meta: &CheckMeta, status: Status, message: impl Into<String>) -> Self {
        Self::base(meta, status, message)
    }

    /// Derives the result of `meta` from the findings that belong to it:
    /// none -> PASS; otherwise FAIL or WARN according to the check's level.
    /// Findings of other checks in the list are ignored.
    pub fn from_findings(meta: &CheckMeta, findings: &[Finding], pass_message: &str) -> Self {
        let mine: Vec<&Finding> = findings.iter().filter(|f| f.check == meta.id).collect();
        let status = match outcome(meta.level, &mine) {
            Outcome::Pass => Status::Pass,
            Outcome::Warn => Status::Warn,
            Outcome::Fail => Status::Fail,
        };
        let message = match mine.as_slice() {
            [] => pass_message.to_owned(),
            [only] => only.message.clone(),
            many => format!("{} problems found", many.len()),
        };
        let mut r = Self::base(meta, status, message);
        r.details = mine
            .iter()
            .map(|f| {
                if f.path.is_empty() {
                    f.message.clone()
                } else {
                    format!("{}: {}", f.path, f.message)
                }
            })
            .collect();
        r
    }

    /// Attaches the expected value (redacted).
    pub fn expected(mut self, v: &Value) -> Self {
        self.expected = Some(redact(v));
        self
    }

    /// Attaches the observed value (redacted).
    pub fn actual(mut self, v: &Value) -> Self {
        self.actual = Some(redact(v));
        self
    }

    /// Adds a detail line.
    pub fn detail(mut self, line: impl Into<String>) -> Self {
        self.details.push(line.into());
        self
    }
}

/// Tool identification stored in every report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInfo {
    /// Always `kite-x402-compat`.
    pub name: String,
    /// Crate version.
    pub version: String,
}

/// What was tested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// `resource`, `facilitator`, `probe`, `inspect` or `self-test`.
    pub kind: String,
    /// Target URL or file; empty when not applicable.
    pub url: String,
}

/// Counts per status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// Number of results.
    pub total: usize,
    /// PASS count.
    pub pass: usize,
    /// FAIL count.
    pub fail: usize,
    /// WARN count.
    pub warn: usize,
    /// SKIP count.
    pub skip: usize,
    /// ERROR count.
    pub error: usize,
}

impl Summary {
    /// Counts the statuses of `results`.
    pub fn of(results: &[TestResult]) -> Self {
        let mut s = Summary {
            total: results.len(),
            ..Default::default()
        };
        for r in results {
            match r.status {
                Status::Pass => s.pass += 1,
                Status::Fail => s.fail += 1,
                Status::Warn => s.warn += 1,
                Status::Skip => s.skip += 1,
                Status::Error => s.error += 1,
            }
        }
        s
    }
}

/// A complete run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// JSON layout version ([`SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Tool identification.
    pub tool: ToolInfo,
    /// What was tested.
    pub target: Target,
    /// Name of the profile used, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// RFC 3339 UTC start time.
    pub started_at: String,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Counts per status.
    pub summary: Summary,
    /// One result per check, in catalogue order where the runner sorts them.
    pub results: Vec<TestResult>,
}

impl Report {
    /// Pretty JSON, the stable machine-readable form.
    pub fn to_json(&self) -> String {
        // Serialising plain structs of strings/numbers cannot fail.
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    /// Parses a report previously written by [`Report::to_json`], refusing
    /// layouts from a different `schema_version`.
    pub fn from_json(s: &str) -> Result<Self, String> {
        let r: Report = serde_json::from_str(s).map_err(|e| format!("not a report: {e}"))?;
        if r.schema_version != SCHEMA_VERSION {
            return Err(format!(
                "unsupported report schema_version {} (this tool reads {SCHEMA_VERSION})",
                r.schema_version
            ));
        }
        Ok(r)
    }
}

/// Collects results and stamps the report.
#[derive(Debug)]
pub struct ReportBuilder {
    kind: String,
    url: String,
    profile: Option<String>,
    started_at: String,
    results: Vec<TestResult>,
}

impl ReportBuilder {
    /// Starts a report for a target of `kind`; the start time is now (UTC).
    pub fn new(kind: &str, url: &str) -> Self {
        let started_at = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_default();
        Self {
            kind: kind.to_owned(),
            url: url.to_owned(),
            profile: None,
            started_at,
            results: Vec::new(),
        }
    }

    /// Records the profile name.
    pub fn profile(mut self, name: impl Into<String>) -> Self {
        self.profile = Some(name.into());
        self
    }

    /// Overrides the start time (deterministic tests).
    pub fn started_at(mut self, rfc3339: impl Into<String>) -> Self {
        self.started_at = rfc3339.into();
        self
    }

    /// Adds one result.
    pub fn push(&mut self, r: TestResult) {
        self.results.push(r);
    }

    /// Adds many results.
    pub fn extend(&mut self, rs: impl IntoIterator<Item = TestResult>) {
        self.results.extend(rs);
    }

    /// Finishes the report; results are ordered by catalogue position (unknown
    /// IDs last, insertion order otherwise preserved).
    pub fn finish(mut self, duration_ms: u64) -> Report {
        let pos = |id: &str| {
            x402_core::catalog::CATALOG
                .iter()
                .position(|c| c.id == id)
                .unwrap_or(usize::MAX)
        };
        self.results.sort_by_key(|r| pos(&r.id)); // stable
        Report {
            schema_version: SCHEMA_VERSION,
            tool: ToolInfo {
                name: "kite-x402-compat".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
            target: Target {
                kind: self.kind,
                url: self.url,
            },
            profile: self.profile,
            started_at: self.started_at,
            duration_ms,
            summary: Summary::of(&self.results),
            results: self.results,
        }
    }
}

/// Process exit code for a report: `1` when any check FAILED (or WARNed with
/// `strict`), else `3` when the tool itself hit ERRORs, else `0`.
///
/// A confirmed violation outranks an infrastructure error because it is the
/// more actionable signal. Usage errors (`2`) are decided by the CLI.
pub fn exit_code(report: &Report, strict: bool) -> i32 {
    let s = report.summary;
    if s.fail > 0 || (strict && s.warn > 0) {
        1
    } else if s.error > 0 {
        3
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use x402_core::catalog::lookup;

    fn meta(id: &str) -> &'static CheckMeta {
        lookup(id).unwrap()
    }

    #[test]
    fn from_findings_maps_levels_to_statuses() {
        let none: Vec<Finding> = vec![];
        assert_eq!(
            TestResult::from_findings(meta("SCH-001"), &none, "ok").status,
            Status::Pass
        );

        let e = vec![Finding::error("SCH-001", "x402Version", "bad")];
        let r = TestResult::from_findings(meta("SCH-001"), &e, "ok");
        assert_eq!((r.status, r.message.as_str()), (Status::Fail, "bad"));
        assert_eq!(r.details, vec!["x402Version: bad"]);

        // same error in a recommended check only warns
        let e = vec![Finding::error("OPT-001", "accepts", "dup")];
        assert_eq!(
            TestResult::from_findings(meta("OPT-001"), &e, "ok").status,
            Status::Warn
        );
    }

    #[test]
    fn from_findings_ignores_other_checks_and_counts_many() {
        let fs = vec![
            Finding::error("SCH-004", "a", "x"),
            Finding::error("SCH-004", "b", "y"),
            Finding::error("SCH-005", "c", "z"),
        ];
        let r = TestResult::from_findings(meta("SCH-004"), &fs, "ok");
        assert_eq!(r.message, "2 problems found");
        assert_eq!(r.details.len(), 2);
        assert_eq!(
            TestResult::from_findings(meta("SCH-006"), &fs, "ok").status,
            Status::Pass
        );
    }

    #[test]
    fn expected_and_actual_are_redacted() {
        let r = TestResult::pass(meta("HTTP-001"), "ok")
            .actual(&json!({"signature": "0xsecret", "status": 402}));
        let text = serde_json::to_string(&r).unwrap();
        assert!(!text.contains("0xsecret"));
        assert!(text.contains("402"));
    }

    fn report_with(statuses: &[(&str, Status)]) -> Report {
        let mut b = ReportBuilder::new("resource", "https://x").started_at("2026-11-19T00:00:00Z");
        for (id, s) in statuses {
            b.push(TestResult::with_status(meta(id), *s, "m"));
        }
        b.finish(5)
    }

    #[test]
    fn builder_sorts_by_catalogue_order_and_summarises() {
        let r = report_with(&[
            ("SCH-004", Status::Fail),
            ("HTTP-001", Status::Pass),
            ("SCH-001", Status::Warn),
        ]);
        let ids: Vec<_> = r.results.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids, ["HTTP-001", "SCH-001", "SCH-004"]);
        assert_eq!(
            r.summary,
            Summary {
                total: 3,
                pass: 1,
                fail: 1,
                warn: 1,
                skip: 0,
                error: 0
            }
        );
        assert_eq!(r.schema_version, SCHEMA_VERSION);
    }

    #[test]
    fn exit_codes() {
        assert_eq!(
            exit_code(&report_with(&[("HTTP-001", Status::Pass)]), false),
            0
        );
        assert_eq!(
            exit_code(&report_with(&[("HTTP-001", Status::Skip)]), false),
            0
        );
        assert_eq!(
            exit_code(&report_with(&[("HTTP-001", Status::Warn)]), false),
            0
        );
        assert_eq!(
            exit_code(&report_with(&[("HTTP-001", Status::Warn)]), true),
            1
        );
        assert_eq!(
            exit_code(&report_with(&[("HTTP-001", Status::Fail)]), false),
            1
        );
        assert_eq!(
            exit_code(&report_with(&[("HTTP-001", Status::Error)]), false),
            3
        );
        // a confirmed failure outranks an infrastructure error
        let both = report_with(&[("HTTP-001", Status::Error), ("HTTP-002", Status::Fail)]);
        assert_eq!(exit_code(&both, false), 1);
    }

    #[test]
    fn json_round_trip_and_version_guard() {
        let r = report_with(&[("HTTP-001", Status::Pass)]);
        let back = Report::from_json(&r.to_json()).unwrap();
        assert_eq!(back, r);
        let mut v: Value = serde_json::from_str(&r.to_json()).unwrap();
        assert_eq!(v["results"][0]["status"], "PASS");
        v["schema_version"] = json!(99);
        assert!(Report::from_json(&v.to_string())
            .unwrap_err()
            .contains("schema_version 99"));
        assert!(Report::from_json("{}").is_err());
    }

    #[test]
    fn started_at_defaults_to_rfc3339_utc() {
        let r = ReportBuilder::new("inspect", "f").finish(0);
        assert!(
            r.started_at.ends_with('Z') && r.started_at.contains('T'),
            "{}",
            r.started_at
        );
    }
}
