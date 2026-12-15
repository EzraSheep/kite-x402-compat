//! Network profiles: expectations about one deployment (for example Kite).
//!
//! A profile is *configuration with provenance*, not logic: which networks, which
//! asset contract on each, how many decimals, and the EIP-712 domain the asset's
//! `transferWithAuthorization` signature is bound to. The values are only as good
//! as their source, so a profile records where it came from and whether anyone
//! verified it on chain. The checks that use a profile live in [`crate::kite`].

use std::collections::BTreeSet;

use serde::Deserialize;
use thiserror::Error;

use crate::caip2;

/// The asset a network charges in.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetProfile {
    /// Contract address (EVM: `0x` plus 40 hex digits).
    pub address: String,
    /// Ticker, for messages.
    pub symbol: String,
    /// Fractional digits of the token.
    pub decimals: u32,
    /// EIP-712 domain `name` the token's signature check uses.
    #[serde(default)]
    pub eip712_name: Option<String>,
    /// EIP-712 domain `version`.
    #[serde(default)]
    pub eip712_version: Option<String>,
}

/// One network of a profile.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkProfile {
    /// CAIP-2 identifier, e.g. `eip155:2368`.
    pub id: String,
    /// Schemes the deployment offers on this network.
    pub schemes: Vec<String>,
    /// JSON-RPC endpoint (read-only checks only).
    #[serde(default)]
    pub rpc_url: Option<String>,
    /// The asset.
    pub asset: AssetProfile,
}

impl NetworkProfile {
    /// The EVM chain id, when the network is `eip155:<id>`.
    pub fn evm_chain_id(&self) -> Option<u64> {
        let c = caip2::parse(&self.id).ok()?;
        (c.namespace == "eip155")
            .then(|| c.reference.parse().ok())
            .flatten()
    }

    /// Whether two asset identifiers are the same on this network: EVM
    /// addresses compare case-insensitively (checksum casing is not identity),
    /// anything else exactly.
    pub fn same_asset(&self, other: &str) -> bool {
        if self.evm_chain_id().is_some() {
            self.asset.address.eq_ignore_ascii_case(other)
        } else {
            self.asset.address == other
        }
    }
}

/// A deployment profile.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Short name used in reports.
    pub name: String,
    /// One-line description.
    #[serde(default)]
    pub description: String,
    /// Where the values come from.
    #[serde(default)]
    pub provenance: String,
    /// Whether the values were verified on chain (never assumed).
    #[serde(default)]
    pub verified_on_chain: bool,
    /// Default facilitator base URL, if the deployment has one.
    #[serde(default)]
    pub facilitator_url: Option<String>,
    /// The networks.
    pub networks: Vec<NetworkProfile>,
}

/// Why a profile could not be used.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProfileError {
    /// Not valid TOML, or fields of the wrong shape.
    #[error("cannot parse the profile: {0}")]
    Parse(String),
    /// Parsed, but internally inconsistent.
    #[error("invalid profile: {}", .0.join("; "))]
    Invalid(Vec<String>),
}

const BUILTIN: [(&str, &str); 2] = [
    (
        "kite-testnet",
        include_str!("../../../profiles/kite-testnet.toml"),
    ),
    (
        "kite-mainnet",
        include_str!("../../../profiles/kite-mainnet.toml"),
    ),
];

/// Names of the built-in profiles.
pub fn builtin_names() -> Vec<&'static str> {
    BUILTIN.iter().map(|(n, _)| *n).collect()
}

fn is_evm_address(s: &str) -> bool {
    s.len() == 42 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_http_url(s: &str) -> bool {
    (s.starts_with("https://") || s.starts_with("http://"))
        && s.len() > 8
        && !s.contains(char::is_whitespace)
}

impl Profile {
    /// Parses and validates a profile from TOML.
    pub fn from_toml(text: &str) -> Result<Profile, ProfileError> {
        let p: Profile = toml::from_str(text).map_err(|e| ProfileError::Parse(e.to_string()))?;
        p.validate()?;
        Ok(p)
    }

    /// A built-in profile by name (`kite-testnet`, `kite-mainnet`).
    pub fn builtin(name: &str) -> Option<Profile> {
        BUILTIN
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, t)| Profile::from_toml(t).ok())
    }

    /// The network of this profile with CAIP-2 id `id`.
    pub fn network(&self, id: &str) -> Option<&NetworkProfile> {
        self.networks.iter().find(|n| n.id == id)
    }

    fn validate(&self) -> Result<(), ProfileError> {
        let mut problems = Vec::new();
        if self.name.trim().is_empty() {
            problems.push("name must not be empty".to_owned());
        }
        if self.networks.is_empty() {
            problems.push("at least one [[networks]] entry is required".to_owned());
        }
        if let Some(u) = &self.facilitator_url {
            if !is_http_url(u) {
                problems.push(format!("facilitator_url {u:?} must be an http(s) URL"));
            }
        }
        let mut seen = BTreeSet::new();
        for n in &self.networks {
            let at = format!("network {:?}", n.id);
            if let Err(e) = caip2::parse(&n.id) {
                problems.push(format!("{at}: not CAIP-2 ({e})"));
            }
            if !seen.insert(n.id.as_str()) {
                problems.push(format!("{at}: listed twice"));
            }
            if n.schemes.is_empty() || n.schemes.iter().any(|s| s.trim().is_empty()) {
                problems.push(format!("{at}: schemes must be a non-empty list of names"));
            }
            if let Some(u) = &n.rpc_url {
                if !is_http_url(u) {
                    problems.push(format!("{at}: rpc_url {u:?} must be an http(s) URL"));
                }
            }
            if n.evm_chain_id().is_some() && !is_evm_address(&n.asset.address) {
                problems.push(format!(
                    "{at}: asset address {:?} must be 0x followed by 40 hex digits",
                    n.asset.address
                ));
            }
            if n.asset.address.trim().is_empty() {
                problems.push(format!("{at}: asset address must not be empty"));
            }
            if n.asset.decimals > 36 {
                problems.push(format!(
                    "{at}: decimals {} is implausible (max 36)",
                    n.asset.decimals
                ));
            }
            for (field, v) in [
                ("eip712_name", &n.asset.eip712_name),
                ("eip712_version", &n.asset.eip712_version),
            ] {
                if v.as_deref().is_some_and(|s| s.trim().is_empty()) {
                    problems.push(format!("{at}: {field} must not be empty when given"));
                }
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(ProfileError::Invalid(problems))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
        name = "t"
        [[networks]]
        id = "eip155:2368"
        schemes = ["exact"]
        [networks.asset]
        address = "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A"
        symbol = "T"
        decimals = 18
    "#;

    fn invalid(text: &str) -> Vec<String> {
        match Profile::from_toml(text) {
            Err(ProfileError::Invalid(p)) => p,
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn both_builtin_profiles_load_and_carry_their_provenance() {
        assert_eq!(builtin_names(), ["kite-testnet", "kite-mainnet"]);
        let t = Profile::builtin("kite-testnet").unwrap();
        let n = t.network("eip155:2368").unwrap();
        assert_eq!((n.asset.decimals, n.asset.symbol.as_str()), (18, "pieUSD"));
        assert_eq!(n.evm_chain_id(), Some(2368));
        assert_eq!(n.asset.eip712_name.as_deref(), Some("pieUSD"));
        let m = Profile::builtin("kite-mainnet").unwrap();
        let n = m.network("eip155:2366").unwrap();
        assert_eq!(
            (n.asset.decimals, n.asset.eip712_version.as_deref()),
            (6, Some("2"))
        );
        for p in [&t, &m] {
            assert!(!p.verified_on_chain, "nothing was verified on chain");
            assert!(
                p.provenance.contains("kite-x402-axum") && p.provenance.contains("kite-x402-hono")
            );
            assert_eq!(
                p.facilitator_url.as_deref(),
                Some("https://facilitator.pieverse.io/v2")
            );
        }
        assert!(Profile::builtin("nope").is_none());
    }

    #[test]
    fn the_two_networks_differ_in_decimals_which_is_why_the_profile_exists() {
        let t = Profile::builtin("kite-testnet").unwrap();
        let m = Profile::builtin("kite-mainnet").unwrap();
        assert_ne!(t.networks[0].asset.decimals, m.networks[0].asset.decimals);
    }

    #[test]
    fn a_minimal_profile_parses_with_defaults() {
        let p = Profile::from_toml(MINIMAL).unwrap();
        assert!(!p.verified_on_chain && p.provenance.is_empty() && p.facilitator_url.is_none());
        assert_eq!(p.networks[0].asset.eip712_name, None);
    }

    #[test]
    fn syntax_errors_unknown_fields_and_missing_fields_are_parse_errors() {
        for bad in [
            "name = ",
            "name = \"t\"\nnetworks = []\nextra = 1",
            "name = \"t\"",
            "[[networks]]\nid = \"eip155:1\"",
        ] {
            assert!(
                matches!(Profile::from_toml(bad), Err(ProfileError::Parse(_))),
                "{bad}"
            );
        }
        // a typo in a field name must not be silently ignored
        let typo = MINIMAL.replace("decimals", "decimal");
        assert!(matches!(
            Profile::from_toml(&typo),
            Err(ProfileError::Parse(_))
        ));
    }

    #[test]
    fn every_inconsistency_is_reported_together() {
        let p = invalid(
            r#"
            name = " "
            facilitator_url = "ftp://x"
            [[networks]]
            id = "base"
            schemes = []
            rpc_url = "not a url"
            [networks.asset]
            address = ""
            symbol = "X"
            decimals = 99
            eip712_name = ""
            [[networks]]
            id = "eip155:1"
            schemes = ["exact"]
            [networks.asset]
            address = "0x123"
            symbol = "Y"
            decimals = 6
            [[networks]]
            id = "eip155:1"
            schemes = ["exact"]
            [networks.asset]
            address = "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A"
            symbol = "Y"
            decimals = 6
        "#,
        );
        let joined = p.join("\n");
        for needle in [
            "name must not be empty",
            "facilitator_url",
            "not CAIP-2",
            "schemes must be",
            "rpc_url",
            "asset address must not be empty",
            "implausible",
            "eip712_name must not be empty",
            "0x followed by 40 hex",
            "listed twice",
        ] {
            assert!(joined.contains(needle), "missing {needle:?} in:\n{joined}");
        }
    }

    #[test]
    fn evm_addresses_compare_case_insensitively_other_assets_exactly() {
        let p = Profile::from_toml(MINIMAL).unwrap();
        let n = &p.networks[0];
        assert!(n.same_asset("0x38129CF4CE5E183EFF248F42A7D345BB1B47621A"));
        assert!(!n.same_asset("0x38129cf4CE5E183eFF248F42A7D345Bb1B47621B"));
        let sol = Profile::from_toml(
            &MINIMAL
                .replace("eip155:2368", "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1")
                .replace("0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A", "So1abc"),
        )
        .unwrap();
        assert!(sol.networks[0].same_asset("So1abc") && !sol.networks[0].same_asset("so1abc"));
        assert_eq!(sol.networks[0].evm_chain_id(), None);
    }
}
