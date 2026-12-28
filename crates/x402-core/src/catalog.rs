//! The check catalogue: every check this tool can report, defined once.
//!
//! `docs/PROTOCOL-COVERAGE.md` is the human-readable matrix; a unit test below
//! fails if the two drift apart (IDs or levels).

use serde::Serialize;

/// How a violation of a check is reported (see `docs/PROTOCOL-COVERAGE.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// The spec text requires it; violations are failures.
    Normative,
    /// The spec is silent; the official reference server behaves this way.
    Reference,
    /// A spec SHOULD or an operational recommendation.
    Recommended,
    /// An expectation the user opted into through a profile file.
    Profile,
}

impl Level {
    /// Whether a confirmed violation is a failure (`true`) or a warning.
    pub fn fails_on_violation(self) -> bool {
        matches!(self, Level::Normative | Level::Profile)
    }

    /// Lower-case name as used in the coverage matrix.
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Normative => "normative",
            Level::Reference => "reference",
            Level::Recommended => "recommended",
            Level::Profile => "profile",
        }
    }
}

/// Grouping used in reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Category {
    /// Status codes and headers.
    #[serde(rename = "HTTP transport")]
    HttpTransport,
    /// Base64 / JSON header encoding.
    #[serde(rename = "Header encoding")]
    HeaderEncoding,
    /// Object structure and field rules.
    #[serde(rename = "Schema validation")]
    Schema,
    /// Multiple payment options and matching.
    #[serde(rename = "Multiple payment options")]
    Options,
    /// Facilitator interface.
    #[serde(rename = "Facilitator")]
    Facilitator,
    /// Verify / resource / settle ordering and failure handling.
    #[serde(rename = "Payment lifecycle")]
    Lifecycle,
    /// Browser access.
    #[serde(rename = "CORS")]
    Cors,
    /// Shared-cache behaviour.
    #[serde(rename = "Cache")]
    Cache,
    /// Kite network profile.
    #[serde(rename = "Kite network")]
    Kite,
}

/// Static description of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CheckMeta {
    /// Stable identifier, e.g. `SCH-004`.
    pub id: &'static str,
    /// Short human-readable name.
    pub name: &'static str,
    /// Report grouping.
    pub category: Category,
    /// How violations are reported.
    pub level: Level,
    /// Where the rule comes from.
    pub spec_ref: &'static str,
}

/// Every check, in report order.
pub const CATALOG: &[CheckMeta] = &[
    CheckMeta {
        id: "HTTP-001",
        name: "Unpaid request returns 402",
        category: Category::HttpTransport,
        level: Level::Normative,
        spec_ref: "http.md Payment Required Signaling",
    },
    CheckMeta {
        id: "HTTP-002",
        name: "PAYMENT-REQUIRED header present",
        category: Category::HttpTransport,
        level: Level::Normative,
        spec_ref: "http.md Payment Required Signaling",
    },
    CheckMeta {
        id: "HTTP-003",
        name: "PAYMENT-REQUIRED header size <= 8 KiB",
        category: Category::HttpTransport,
        level: Level::Recommended,
        spec_ref: "none (operational)",
    },
    CheckMeta {
        id: "HDR-001",
        name: "Header is standard padded base64",
        category: Category::HeaderEncoding,
        level: Level::Normative,
        spec_ref: "http.md; RFC 4648 s4",
    },
    CheckMeta {
        id: "HDR-002",
        name: "Decoded bytes are a UTF-8 JSON object",
        category: Category::HeaderEncoding,
        level: Level::Normative,
        spec_ref: "spec 5.1.1",
    },
    CheckMeta {
        id: "SCH-001",
        name: "x402Version is 2",
        category: Category::Schema,
        level: Level::Normative,
        spec_ref: "spec 5.1.2",
    },
    CheckMeta {
        id: "SCH-002",
        name: "resource.url present; optional field limits",
        category: Category::Schema,
        level: Level::Normative,
        spec_ref: "spec 5.1.2 ResourceInfo",
    },
    CheckMeta {
        id: "SCH-003",
        name: "accepts is a non-empty array",
        category: Category::Schema,
        level: Level::Normative,
        spec_ref: "spec 5.1.2",
    },
    CheckMeta {
        id: "SCH-004",
        name: "Option has required fields with correct JSON types",
        category: Category::Schema,
        level: Level::Normative,
        spec_ref: "spec 5.1.2",
    },
    CheckMeta {
        id: "SCH-005",
        name: "network is CAIP-2",
        category: Category::Schema,
        level: Level::Normative,
        spec_ref: "spec 5.1.2, 11.1",
    },
    CheckMeta {
        id: "SCH-006",
        name: "amount is an atomic-unit digit string",
        category: Category::Schema,
        level: Level::Normative,
        spec_ref: "spec 5.1.2",
    },
    CheckMeta {
        id: "SCH-007",
        name: "maxTimeoutSeconds is a positive integer",
        category: Category::Schema,
        level: Level::Normative,
        spec_ref: "spec 5.1.2",
    },
    CheckMeta {
        id: "SCH-008",
        name: "extra is an object; reserved keys typed",
        category: Category::Schema,
        level: Level::Normative,
        spec_ref: "spec 5.1.2, 6.1",
    },
    CheckMeta {
        id: "SCH-009",
        name: "Extensions have info and schema",
        category: Category::Schema,
        level: Level::Normative,
        spec_ref: "spec 5.1.2",
    },
    CheckMeta {
        id: "SCH-010",
        name: "EVM exact (eip3009): extra.name, extra.version",
        category: Category::Schema,
        level: Level::Normative,
        spec_ref: "schemes/exact/scheme_exact_evm.md",
    },
    CheckMeta {
        id: "OPT-001",
        name: "No exact duplicate options in accepts",
        category: Category::Options,
        level: Level::Recommended,
        spec_ref: "none (spec silent)",
    },
    CheckMeta {
        id: "OPT-002",
        name: "No ambiguous options (same scheme/network/asset/payTo, different amount)",
        category: Category::Options,
        level: Level::Recommended,
        spec_ref: "none (reference picks first match)",
    },
    CheckMeta {
        id: "OPT-003",
        name: "extra.paymentFlow value is a known flow",
        category: Category::Options,
        level: Level::Recommended,
        spec_ref: "spec 6.1",
    },
    CheckMeta {
        id: "OPT-010",
        name: "Every advertised option, echoed exactly, is accepted (first, middle, last)",
        category: Category::Options,
        level: Level::Normative,
        spec_ref: "spec 2, 5.2.2",
    },
    CheckMeta {
        id: "OPT-011",
        name: "accepted with unknown network is rejected",
        category: Category::Options,
        level: Level::Normative,
        spec_ref: "spec 5.2.2",
    },
    CheckMeta {
        id: "OPT-012",
        name: "accepted with unknown asset is rejected",
        category: Category::Options,
        level: Level::Normative,
        spec_ref: "spec 5.2.2",
    },
    CheckMeta {
        id: "OPT-013",
        name: "accepted with a different scheme is rejected",
        category: Category::Options,
        level: Level::Normative,
        spec_ref: "spec 5.2.2",
    },
    CheckMeta {
        id: "OPT-014",
        name: "accepted with a different amount is rejected",
        category: Category::Options,
        level: Level::Normative,
        spec_ref: "spec 5.2.2",
    },
    CheckMeta {
        id: "OPT-015",
        name: "accepted with a different payTo is rejected",
        category: Category::Options,
        level: Level::Normative,
        spec_ref: "spec 5.2.2",
    },
    CheckMeta {
        id: "OPT-016",
        name: "accepted with a different maxTimeoutSeconds is rejected",
        category: Category::Options,
        level: Level::Reference,
        spec_ref: "reference findMatchingRequirements",
    },
    CheckMeta {
        id: "OPT-017",
        name: "accepted with a changed server-declared extra value is rejected",
        category: Category::Options,
        level: Level::Reference,
        spec_ref: "reference findMatchingRequirements",
    },
    CheckMeta {
        id: "OPT-018",
        name: "accepted with an additional extra key is accepted",
        category: Category::Options,
        level: Level::Reference,
        spec_ref: "reference paymentRequirementsMatchAccepted",
    },
    CheckMeta {
        id: "FAC-001",
        name: "GET /supported answers 200 with a JSON object",
        category: Category::Facilitator,
        level: Level::Normative,
        spec_ref: "spec 7.3",
    },
    CheckMeta {
        id: "FAC-002",
        name: "kinds, extensions, signers present with correct types",
        category: Category::Facilitator,
        level: Level::Normative,
        spec_ref: "spec 7.3.1",
    },
    CheckMeta {
        id: "FAC-003",
        name: "Every kind has version, scheme, CAIP-2 network",
        category: Category::Facilitator,
        level: Level::Normative,
        spec_ref: "spec 7.3.1",
    },
    CheckMeta {
        id: "FAC-004",
        name: "signers maps CAIP-2 patterns to string arrays",
        category: Category::Facilitator,
        level: Level::Normative,
        spec_ref: "spec 7.3",
    },
    CheckMeta {
        id: "FAC-005",
        name: "At least one V2 kind is advertised",
        category: Category::Facilitator,
        level: Level::Recommended,
        spec_ref: "spec 7.3",
    },
    CheckMeta {
        id: "PAY-001",
        name: "Unpaid request never reaches the facilitator",
        category: Category::Lifecycle,
        level: Level::Recommended,
        spec_ref: "none",
    },
    CheckMeta {
        id: "PAY-002",
        name: "A valid payment is served",
        category: Category::Lifecycle,
        level: Level::Normative,
        spec_ref: "spec 2",
    },
    CheckMeta {
        id: "PAY-003",
        name: "Facilitator call order matches the resolved payment flow",
        category: Category::Lifecycle,
        level: Level::Normative,
        spec_ref: "spec 6.1",
    },
    CheckMeta {
        id: "PAY-004",
        name: "Failure of the pre-resource check blocks the resource",
        category: Category::Lifecycle,
        level: Level::Normative,
        spec_ref: "spec 6.1 invariant",
    },
    CheckMeta {
        id: "PAY-005",
        name: "Failed post-resource settle is not served as success",
        category: Category::Lifecycle,
        level: Level::Normative,
        spec_ref: "http.md Error Handling",
    },
    CheckMeta {
        id: "PAY-006",
        name: "Facilitator 5xx / invalid JSON / hang blocks the resource (fail closed)",
        category: Category::Lifecycle,
        level: Level::Recommended,
        spec_ref: "none",
    },
    CheckMeta {
        id: "PAY-007",
        name: "PAYMENT-RESPONSE on success is a valid SettlementResponse",
        category: Category::Lifecycle,
        level: Level::Normative,
        spec_ref: "spec 5.3",
    },
    CheckMeta {
        id: "PAY-008",
        name: "Server verifies against its own advertised requirements",
        category: Category::Lifecycle,
        level: Level::Normative,
        spec_ref: "spec 5.2.2, 7.1",
    },
    CheckMeta {
        id: "CORS-001",
        name: "402 carries Access-Control-Allow-Origin for the caller",
        category: Category::Cors,
        level: Level::Recommended,
        spec_ref: "http.md Browser clients",
    },
    CheckMeta {
        id: "CORS-002",
        name: "Access-Control-Expose-Headers names both response headers",
        category: Category::Cors,
        level: Level::Recommended,
        spec_ref: "http.md Browser clients",
    },
    CheckMeta {
        id: "CORS-003",
        name: "Preflight is answered without payment",
        category: Category::Cors,
        level: Level::Recommended,
        spec_ref: "http.md Browser clients",
    },
    CheckMeta {
        id: "CORS-004",
        name: "Preflight allows PAYMENT-SIGNATURE and Content-Type",
        category: Category::Cors,
        level: Level::Recommended,
        spec_ref: "http.md Browser clients",
    },
    CheckMeta {
        id: "CORS-005",
        name: "Preflight sends a non-trivial Access-Control-Max-Age",
        category: Category::Cors,
        level: Level::Recommended,
        spec_ref: "http.md Browser clients",
    },
    CheckMeta {
        id: "CORS-006",
        name: "Vary: Origin when the origin is reflected",
        category: Category::Cors,
        level: Level::Recommended,
        spec_ref: "http.md Browser clients",
    },
    CheckMeta {
        id: "CACHE-001",
        name: "The 402 is not marked shared-cacheable",
        category: Category::Cache,
        level: Level::Recommended,
        spec_ref: "http.md Browser clients",
    },
    CheckMeta {
        id: "KITE-001",
        name: "Profile file loads and is internally valid",
        category: Category::Kite,
        level: Level::Profile,
        spec_ref: "n/a",
    },
    CheckMeta {
        id: "KITE-002",
        name: "An advertised option targets a profile network",
        category: Category::Kite,
        level: Level::Profile,
        spec_ref: "n/a",
    },
    CheckMeta {
        id: "KITE-003",
        name: "Asset equals the profile's asset for that network",
        category: Category::Kite,
        level: Level::Profile,
        spec_ref: "n/a",
    },
    CheckMeta {
        id: "KITE-004",
        name: "Scheme is one the profile expects",
        category: Category::Kite,
        level: Level::Profile,
        spec_ref: "n/a",
    },
    CheckMeta {
        id: "KITE-005",
        name: "extra.name / extra.version equal the profile's EIP-712 domain",
        category: Category::Kite,
        level: Level::Profile,
        spec_ref: "n/a",
    },
    CheckMeta {
        id: "KITE-006",
        name: "Amount is plausible for the asset's decimals",
        category: Category::Kite,
        level: Level::Recommended,
        spec_ref: "n/a",
    },
    CheckMeta {
        id: "KITE-007",
        name: "Facilitator advertises the profile's version/scheme/network",
        category: Category::Kite,
        level: Level::Profile,
        spec_ref: "spec 7.3",
    },
    CheckMeta {
        id: "KITE-008",
        name: "RPC eth_chainId equals the profile network (opt-in)",
        category: Category::Kite,
        level: Level::Profile,
        spec_ref: "n/a",
    },
    CheckMeta {
        id: "KITE-009",
        name: "Asset address has contract code on the RPC (opt-in)",
        category: Category::Kite,
        level: Level::Profile,
        spec_ref: "n/a",
    },
    CheckMeta {
        id: "KITE-010",
        name: "Asset decimals() equals the profile's decimals (opt-in)",
        category: Category::Kite,
        level: Level::Profile,
        spec_ref: "n/a",
    },
    CheckMeta {
        id: "KITE-011",
        name:
            "Asset name() / version() equal the profile's EIP-712 domain (opt-in, not conclusive)",
        category: Category::Kite,
        level: Level::Recommended,
        spec_ref: "n/a",
    },
];

/// Looks a check up by ID.
pub fn lookup(id: &str) -> Option<&'static CheckMeta> {
    CATALOG.iter().find(|c| c.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_are_unique() {
        let mut seen = HashSet::new();
        for c in CATALOG {
            assert!(seen.insert(c.id), "duplicate check id {}", c.id);
        }
    }

    #[test]
    fn catalogue_matches_the_coverage_document() {
        let doc = include_str!("../../../docs/PROTOCOL-COVERAGE.md");
        let mut in_doc = Vec::new();
        for line in doc.lines() {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            // | ID | feature | spec | level | x402-conformance | status |
            if cells.len() >= 6 {
                let id = cells[1];
                let is_id = id.split_once('-').is_some_and(|(p, n)| {
                    p.chars().all(|c| c.is_ascii_uppercase())
                        && n.chars().all(|c| c.is_ascii_digit())
                });
                if is_id {
                    in_doc.push((id, cells[4]));
                }
            }
        }
        let cat: Vec<(&str, &str)> = CATALOG.iter().map(|c| (c.id, c.level.as_str())).collect();
        assert_eq!(
            in_doc, cat,
            "docs/PROTOCOL-COVERAGE.md and catalog.rs differ"
        );
    }

    #[test]
    fn lookup_finds_known_and_rejects_unknown() {
        assert_eq!(lookup("HTTP-001").map(|c| c.level), Some(Level::Normative));
        assert!(lookup("NOPE-999").is_none());
    }

    #[test]
    fn violation_semantics_follow_the_level() {
        assert!(Level::Normative.fails_on_violation());
        assert!(Level::Profile.fails_on_violation());
        assert!(!Level::Reference.fails_on_violation());
        assert!(!Level::Recommended.fails_on_violation());
    }
}
