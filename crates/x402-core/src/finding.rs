//! Findings: what validators report. They are independent of transport and of
//! how results are presented.

use serde::Serialize;

use crate::catalog::Level;

/// Severity of a single finding.
///
/// A `Warning` finding can only ever produce a `WARN` result, even inside a
/// normative check (for example an implausibly long timeout).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Suspicious or non-recommended, not a confirmed violation.
    Warning,
    /// A confirmed violation of the check's rule.
    Error,
}

/// One problem found by a validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// ID of the check this finding belongs to, e.g. `SCH-004`.
    pub check: &'static str,
    /// Severity.
    pub severity: Severity,
    /// JSON-pointer-like location, e.g. `accepts[1].amount`.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

impl Finding {
    /// A confirmed violation.
    pub fn error(check: &'static str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            check,
            severity: Severity::Error,
            path: path.into(),
            message: message.into(),
        }
    }

    /// A suspicious but not confirmed problem.
    pub fn warn(check: &'static str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            check,
            severity: Severity::Warning,
            path: path.into(),
            message: message.into(),
        }
    }
}

/// Result of evaluating the findings of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// No findings.
    Pass,
    /// Only warnings, or errors in a non-failing level.
    Warn,
    /// A confirmed violation of a normative or profile check.
    Fail,
}

/// Decides the outcome of a check from its level and its findings.
pub fn outcome(level: Level, findings: &[&Finding]) -> Outcome {
    if findings.is_empty() {
        return Outcome::Pass;
    }
    let has_error = findings.iter().any(|f| f.severity == Severity::Error);
    if has_error && level.fails_on_violation() {
        Outcome::Fail
    } else {
        Outcome::Warn
    }
}

/// Convenience: findings of one check out of a mixed list.
pub fn for_check<'a>(findings: &'a [Finding], check: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.check == check).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(sev: Severity) -> Finding {
        Finding {
            check: "X-1",
            severity: sev,
            path: String::new(),
            message: String::new(),
        }
    }

    #[test]
    fn no_findings_pass() {
        assert_eq!(outcome(Level::Normative, &[]), Outcome::Pass);
    }

    #[test]
    fn error_fails_only_in_failing_levels() {
        let e = f(Severity::Error);
        assert_eq!(outcome(Level::Normative, &[&e]), Outcome::Fail);
        assert_eq!(outcome(Level::Profile, &[&e]), Outcome::Fail);
        assert_eq!(outcome(Level::Reference, &[&e]), Outcome::Warn);
        assert_eq!(outcome(Level::Recommended, &[&e]), Outcome::Warn);
    }

    #[test]
    fn warning_never_fails_even_in_a_normative_check() {
        let w = f(Severity::Warning);
        assert_eq!(outcome(Level::Normative, &[&w]), Outcome::Warn);
    }

    #[test]
    fn mixed_findings_take_the_worst() {
        let (w, e) = (f(Severity::Warning), f(Severity::Error));
        assert_eq!(outcome(Level::Normative, &[&w, &e]), Outcome::Fail);
    }
}
