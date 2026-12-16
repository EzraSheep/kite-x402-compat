//! Profile checks for Kite (KITE-002 ... KITE-007).
//!
//! These compare what a server or facilitator advertises with a [`Profile`]. They
//! are pure functions over JSON, like the validators: no I/O. The README of
//! gokite-ai/kite-x402-services names the two traps most of them exist for: the
//! EIP-712 domain in `extra` must match the token exactly (or every signature is
//! rejected), and the facilitator must list the network and scheme.
//!
//! `KITE-001` (profile loaded) and the RPC checks `KITE-008` / `KITE-009` are
//! produced elsewhere.

use serde_json::Value;

use crate::amount::AtomicAmount;
use crate::finding::Finding;
use crate::profile::{NetworkProfile, Profile};

/// Amounts below `10^-DUST_EXP` whole tokens are reported as implausible.
const DUST_EXP: u32 = 9;
/// Amounts of `10^HUGE_EXP` whole tokens or more are reported as implausible.
const HUGE_EXP: usize = 9;

/// Result of [`check_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionChecks {
    /// KITE-002 ... KITE-006 findings.
    pub findings: Vec<Finding>,
    /// How many advertised options target a network of the profile; when 0 the
    /// per-option checks had nothing to look at.
    pub targeted: usize,
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn extra_text<'a>(opt: &'a Value, key: &str) -> Option<&'a str> {
    opt.get("extra")
        .and_then(|e| e.get(key))
        .and_then(Value::as_str)
}

fn check_amount(net: &NetworkProfile, opt: &Value, path: &str, out: &mut Vec<Finding>) {
    let Some(amount) = text(opt, "amount").and_then(|a| AtomicAmount::parse(a).ok()) else {
        return;
    };
    if amount.is_zero() {
        return; // SCH-006 already warns about a zero amount
    }
    let a = &net.asset;
    let whole = amount.to_decimal(a.decimals);
    let dust_exp = a.decimals.saturating_sub(DUST_EXP);
    if dust_exp > 0 && amount.is_below_pow10(dust_exp) {
        out.push(Finding::error(
            "KITE-006",
            format!("{path}.amount"),
            format!(
                "{} atomic units is {whole} {} on a {}-decimal asset: below 10^-{DUST_EXP} of a token. A price written for a 6-decimal asset becomes dust on an 18-decimal one",
                amount.as_str(),
                a.symbol,
                a.decimals
            ),
        ));
    } else if amount.digits().saturating_sub(a.decimals as usize) > HUGE_EXP {
        out.push(Finding::error(
            "KITE-006",
            format!("{path}.amount"),
            format!(
                "{} atomic units is {whole} {}: at least 10^{HUGE_EXP} tokens, almost certainly a decimals mix-up (the asset has {} decimals)",
                amount.as_str(),
                a.symbol,
                a.decimals
            ),
        ));
    }
}

fn check_domain(net: &NetworkProfile, opt: &Value, path: &str, out: &mut Vec<Finding>) {
    // The domain belongs to the token's EIP-3009 signature; other transfer
    // methods use a different one.
    if let Some(m) = extra_text(opt, "assetTransferMethod") {
        if m != "eip3009" {
            return;
        }
    }
    for (key, want) in [
        ("name", &net.asset.eip712_name),
        ("version", &net.asset.eip712_version),
    ] {
        let Some(want) = want else { continue };
        match extra_text(opt, key) {
            Some(got) if got == want => {}
            Some(got) => out.push(Finding::error(
                "KITE-005",
                format!("{path}.extra.{key}"),
                format!("is {got:?} but the {} token's EIP-712 domain {key} is {want:?}; the facilitator rejects every signature if it does not match exactly", net.asset.symbol),
            )),
            None => out.push(Finding::error(
                "KITE-005",
                format!("{path}.extra.{key}"),
                format!("is missing; the {} token's EIP-712 domain {key} is {want:?}", net.asset.symbol),
            )),
        }
    }
}

/// Checks the advertised `accepts` against the profile.
///
/// An option on a network the profile does not know is ignored (a server may
/// offer several chains); what is required is that at least one option targets
/// the profile, and that every option that does is right.
pub fn check_options(profile: &Profile, options: &[Value]) -> OptionChecks {
    let mut findings = Vec::new();
    let mut targeted = 0;
    for (i, opt) in options.iter().enumerate() {
        let Some(net) = text(opt, "network").and_then(|n| profile.network(n)) else {
            continue;
        };
        targeted += 1;
        let path = format!("accepts[{i}]");

        let asset_ok = text(opt, "asset").is_some_and(|a| net.same_asset(a));
        if !asset_ok {
            findings.push(Finding::error(
                "KITE-003",
                format!("{path}.asset"),
                format!(
                    "is {:?} but {} on {} is {} ({} decimals)",
                    text(opt, "asset").unwrap_or("(missing)"),
                    net.asset.symbol,
                    net.id,
                    net.asset.address,
                    net.asset.decimals
                ),
            ));
        }
        if !text(opt, "scheme").is_some_and(|s| net.schemes.iter().any(|x| x == s)) {
            findings.push(Finding::error(
                "KITE-004",
                format!("{path}.scheme"),
                format!(
                    "is {:?}; the profile expects one of {:?} on {}",
                    text(opt, "scheme").unwrap_or("(missing)"),
                    net.schemes,
                    net.id
                ),
            ));
        }
        if asset_ok {
            // the EIP-712 domain and the decimals describe the profile's token;
            // when another asset is advertised they would only add noise
            check_domain(net, opt, &path, &mut findings);
            check_amount(net, opt, &path, &mut findings);
        }
    }
    if targeted == 0 {
        let wanted: Vec<&str> = profile.networks.iter().map(|n| n.id.as_str()).collect();
        let seen: Vec<&str> = options.iter().filter_map(|o| text(o, "network")).collect();
        findings.push(Finding::error(
            "KITE-002",
            "accepts",
            format!(
                "no advertised option targets {}; the options are on {}",
                wanted.join(" or "),
                if seen.is_empty() {
                    "(none)".to_owned()
                } else {
                    seen.join(", ")
                }
            ),
        ));
    }
    OptionChecks { findings, targeted }
}

/// Checks that a facilitator's `/supported` body lists (version 2, scheme,
/// network) for every network and scheme of the profile (KITE-007).
pub fn check_supported(profile: &Profile, supported: &Value) -> Vec<Finding> {
    let Some(kinds) = supported.get("kinds").and_then(Value::as_array) else {
        return vec![Finding::error(
            "KITE-007",
            "kinds",
            "the body has no `kinds` array to look in",
        )];
    };
    let listed = |scheme: &str, network: &str| {
        kinds.iter().any(|k| {
            k.get("x402Version").and_then(Value::as_u64) == Some(2)
                && text(k, "scheme") == Some(scheme)
                && text(k, "network") == Some(network)
        })
    };
    let mut out = Vec::new();
    for net in &profile.networks {
        for scheme in &net.schemes {
            if !listed(scheme, &net.id) {
                let mine: Vec<String> = kinds
                    .iter()
                    .filter(|k| text(k, "network") == Some(net.id.as_str()))
                    .map(|k| {
                        format!(
                            "v{} {}",
                            k.get("x402Version").and_then(Value::as_u64).unwrap_or(0),
                            text(k, "scheme").unwrap_or("?")
                        )
                    })
                    .collect();
                out.push(Finding::error(
                    "KITE-007",
                    "kinds",
                    format!(
                        "does not list (x402Version 2, {scheme}, {}); for that network it lists: {}",
                        net.id,
                        if mine.is_empty() { "nothing".to_owned() } else { mine.join(", ") }
                    ),
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn testnet() -> Profile {
        Profile::builtin("kite-testnet").unwrap()
    }
    fn mainnet() -> Profile {
        Profile::builtin("kite-mainnet").unwrap()
    }

    fn opt_testnet() -> Value {
        json!({
            "scheme": "exact", "network": "eip155:2368", "amount": "1000000000000000",
            "asset": "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
            "payTo": "0x1111111111111111111111111111111111111111",
            "maxTimeoutSeconds": 60, "extra": {"name": "pieUSD", "version": "1"}
        })
    }

    fn opt_mainnet() -> Value {
        json!({
            "scheme": "exact", "network": "eip155:2366", "amount": "1000",
            "asset": "0x7aB6f3ed87C42eF0aDb67Ed95090f8bF5240149e",
            "payTo": "0x1111111111111111111111111111111111111111",
            "maxTimeoutSeconds": 60, "extra": {"name": "Bridged USDC (Kite AI)", "version": "2"}
        })
    }

    fn ids(c: &OptionChecks) -> Vec<&str> {
        c.findings.iter().map(|f| f.check).collect()
    }

    #[test]
    fn correct_options_on_both_networks_are_clean() {
        let c = check_options(&testnet(), &[opt_testnet()]);
        assert!(c.findings.is_empty(), "{:?}", c.findings);
        assert_eq!(c.targeted, 1);
        assert!(check_options(&mainnet(), &[opt_mainnet()])
            .findings
            .is_empty());
    }

    #[test]
    fn a_server_may_offer_other_chains_as_long_as_one_option_targets_the_profile() {
        let mut other = opt_testnet();
        other["network"] = json!("eip155:84532");
        other["asset"] = json!("0xwhatever");
        let c = check_options(&testnet(), &[other.clone(), opt_testnet()]);
        assert!(c.findings.is_empty());
        assert_eq!(c.targeted, 1);
        let c = check_options(&testnet(), &[other]);
        assert_eq!(ids(&c), ["KITE-002"]);
        assert_eq!(c.targeted, 0);
        assert!(
            c.findings[0].message.contains("eip155:2368")
                && c.findings[0].message.contains("eip155:84532")
        );
        assert!(check_options(&testnet(), &[]).findings[0]
            .message
            .contains("(none)"));
    }

    #[test]
    fn the_mainnet_asset_on_the_testnet_network_is_caught_without_domain_noise() {
        let mut o = opt_testnet();
        o["asset"] = json!("0x7aB6f3ed87C42eF0aDb67Ed95090f8bF5240149e");
        let c = check_options(&testnet(), &[o]);
        assert_eq!(
            ids(&c),
            ["KITE-003"],
            "KITE-005/006 describe the profile's token and stay quiet"
        );
        assert!(
            c.findings[0].message.contains("pieUSD")
                && c.findings[0].message.contains("18 decimals")
        );
    }

    #[test]
    fn asset_casing_is_not_identity() {
        let mut o = opt_testnet();
        o["asset"] = json!("0x38129CF4CE5E183EFF248F42A7D345BB1B47621A");
        assert!(check_options(&testnet(), &[o]).findings.is_empty());
    }

    #[test]
    fn the_scheme_must_be_one_the_profile_offers() {
        let mut o = opt_testnet();
        o["scheme"] = json!("upto");
        assert_eq!(ids(&check_options(&testnet(), &[o])), ["KITE-004"]);
    }

    #[test]
    fn the_eip712_domain_must_match_exactly() {
        let mut o = opt_testnet();
        o["extra"]["name"] = json!("PieUSD");
        o["extra"]["version"] = json!("2");
        let c = check_options(&testnet(), &[o]);
        assert_eq!(c.findings.len(), 2);
        assert!(c.findings.iter().all(|f| f.check == "KITE-005"));
        assert!(
            c.findings[0].message.contains("\"PieUSD\"")
                && c.findings[0].message.contains("rejects every signature")
        );
        // a missing domain is reported with the value it should have
        let mut o = opt_testnet();
        o.as_object_mut().unwrap().remove("extra");
        let c = check_options(&testnet(), &[o]);
        assert!(c
            .findings
            .iter()
            .all(|f| f.check == "KITE-005" && f.message.contains("missing")));
        // the testnet domain on the mainnet token is the classic copy-paste error
        let mut o = opt_mainnet();
        o["extra"] = json!({"name": "pieUSD", "version": "1"});
        assert_eq!(check_options(&mainnet(), &[o]).findings.len(), 2);
    }

    #[test]
    fn other_transfer_methods_have_another_domain_and_are_not_judged() {
        let mut o = opt_testnet();
        o["extra"] = json!({"assetTransferMethod": "permit2"});
        assert!(check_options(&testnet(), &[o.clone()]).findings.is_empty());
        o["extra"] = json!({"assetTransferMethod": "eip3009", "name": "wrong", "version": "1"});
        assert_eq!(ids(&check_options(&testnet(), &[o])), ["KITE-005"]);
    }

    #[test]
    fn a_six_decimal_price_on_the_eighteen_decimal_token_is_dust() {
        let mut o = opt_testnet();
        o["amount"] = json!("1000"); // 0.001 USDC.e written by habit
        let c = check_options(&testnet(), &[o]);
        assert_eq!(ids(&c), ["KITE-006"]);
        assert!(
            c.findings[0].message.contains("0.000000000000001 pieUSD"),
            "{}",
            c.findings[0].message
        );
        // the same atomic amount is fine on the 6-decimal token
        assert!(check_options(&mainnet(), &[opt_mainnet()])
            .findings
            .is_empty());
    }

    #[test]
    fn the_dust_and_huge_thresholds_sit_where_documented() {
        let at = |amount: &str| {
            let mut o = opt_testnet();
            o["amount"] = json!(amount);
            check_options(&testnet(), &[o]).findings.len()
        };
        assert_eq!(at("999999999"), 1); // < 10^9 atomic units (< 1e-9 token)
        assert_eq!(at("1000000000"), 0);
        assert_eq!(at("0"), 0, "zero is SCH-006's business");
        // huge: >= 10^9 whole tokens (10^27 atomic units at 18 decimals)
        assert_eq!(at("999999999999999999999999999"), 0);
        assert_eq!(at("1000000000000000000000000000"), 1);
        let mut o = opt_mainnet();
        o["amount"] = json!("1000000000000000"); // 1e9 USDC.e: an 18-decimal habit on a 6-decimal token
        assert_eq!(check_options(&mainnet(), &[o]).findings.len(), 1);
        let mut o = opt_mainnet();
        o["amount"] = json!("1"); // 1e-6 USDC.e is the smallest unit and legitimate
        assert!(check_options(&mainnet(), &[o]).findings.is_empty());
    }

    #[test]
    fn malformed_options_do_not_panic() {
        let c = check_options(
            &testnet(),
            &[
                json!("x"),
                json!({"network": "eip155:2368"}),
                json!({"network": 5}),
            ],
        );
        assert!(c.findings.iter().any(|f| f.check == "KITE-003") && c.targeted == 1);
    }

    fn supported(kinds: Value) -> Value {
        json!({"kinds": kinds, "extensions": [], "signers": {}})
    }

    #[test]
    fn the_facilitator_must_list_version_two_scheme_and_network() {
        let good =
            supported(json!([{"x402Version": 2, "scheme": "exact", "network": "eip155:2368"}]));
        assert!(check_supported(&testnet(), &good).is_empty());
        let wrong_net =
            supported(json!([{"x402Version": 2, "scheme": "exact", "network": "eip155:2366"}]));
        let f = check_supported(&testnet(), &wrong_net);
        assert_eq!(f.len(), 1);
        assert!(f[0].message.contains("eip155:2368") && f[0].message.contains("nothing"));
        let v1_only =
            supported(json!([{"x402Version": 1, "scheme": "exact", "network": "eip155:2368"}]));
        let f = check_supported(&testnet(), &v1_only);
        assert!(f[0].message.contains("v1 exact"), "{}", f[0].message);
        let wrong_scheme =
            supported(json!([{"x402Version": 2, "scheme": "upto", "network": "eip155:2368"}]));
        assert_eq!(check_supported(&testnet(), &wrong_scheme).len(), 1);
        assert_eq!(check_supported(&testnet(), &json!({})).len(), 1);
    }
}
