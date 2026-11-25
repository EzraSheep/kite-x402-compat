//! The option-matching oracle and the mutations used to probe it.
//!
//! The spec does not say how a server must compare `PaymentPayload.accepted`
//! with its own `accepts` (see docs/RESEARCH.md section 1). This module encodes
//! the behaviour of the official TypeScript reference server
//! (`findMatchingRequirements` / `paymentRequirementsMatchAccepted`):
//!
//! * every top-level field except `extra` must be deep-equal, and no field may
//!   be added or removed;
//! * every key the server declared in `extra` must appear in `accepted.extra`
//!   with a matching value (objects match as subsets, everything else
//!   exactly); clients may *add* `extra` keys;
//! * keys the scheme declares as dynamic may differ and are ignored (the
//!   caller lists them, they cannot be discovered black-box);
//! * the first matching option wins.
//!
//! Comparison is on raw JSON so unknown fields take part, and numbers compare
//! by value (`60` equals `60.0`, as in JavaScript).

use serde_json::{Map, Value};

use crate::catalog::Level;

/// One difference between an advertised option and an `accepted` object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDiff {
    /// Location, e.g. `amount` or `extra.name`.
    pub path: String,
    /// What the server advertised (`None` if the field is absent there).
    pub expected: Option<Value>,
    /// What `accepted` carries (`None` if the field is absent there).
    pub actual: Option<Value>,
}

/// Result of comparing one `accepted` object with one advertised option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchResult {
    /// The server should treat `accepted` as this option.
    Match,
    /// It should not; every differing field is listed.
    Mismatch(Vec<FieldDiff>),
}

impl MatchResult {
    /// Whether this is [`MatchResult::Match`].
    pub fn is_match(&self) -> bool {
        matches!(self, MatchResult::Match)
    }
}

/// Matching configuration.
#[derive(Debug, Clone, Default)]
pub struct MatchConfig {
    /// `extra` keys the scheme treats as dynamic (ignored when matching).
    pub dynamic_extra_fields: Vec<String>,
}

/// JSON equality where numbers compare by value.
pub fn json_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            if let (Some(i), Some(j)) = (x.as_i64(), y.as_i64()) {
                i == j
            } else if let (Some(i), Some(j)) = (x.as_u64(), y.as_u64()) {
                i == j
            } else {
                x.as_f64() == y.as_f64()
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| json_eq(p, q))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).is_some_and(|w| json_eq(v, w)))
        }
        _ => a == b,
    }
}

/// `expected` is contained in `actual`: objects recursively as subsets,
/// everything else by [`json_eq`].
fn subset(expected: &Value, actual: &Value) -> bool {
    match (expected, actual) {
        (Value::Object(e), Value::Object(a)) => e
            .iter()
            .all(|(k, v)| a.get(k).is_some_and(|w| subset(v, w))),
        _ => json_eq(expected, actual),
    }
}

fn diff_core(adv: &Map<String, Value>, acc: &Map<String, Value>, out: &mut Vec<FieldDiff>) {
    let mut keys: Vec<&String> = adv
        .keys()
        .chain(acc.keys())
        .filter(|k| *k != "extra")
        .collect();
    keys.sort();
    keys.dedup();
    for k in keys {
        let (e, a) = (adv.get(k), acc.get(k));
        let same = match (e, a) {
            (Some(x), Some(y)) => json_eq(x, y),
            (None, None) => true,
            _ => false,
        };
        if !same {
            out.push(FieldDiff {
                path: k.clone(),
                expected: e.cloned(),
                actual: a.cloned(),
            });
        }
    }
}

fn diff_extra(
    adv: &Map<String, Value>,
    acc: &Map<String, Value>,
    cfg: &MatchConfig,
    out: &mut Vec<FieldDiff>,
) {
    let Some(Value::Object(declared)) = adv.get("extra") else {
        return;
    };
    let given = acc.get("extra").and_then(Value::as_object);
    for (k, v) in declared {
        if cfg.dynamic_extra_fields.iter().any(|d| d == k) {
            continue;
        }
        let a = given.and_then(|g| g.get(k));
        if !a.is_some_and(|w| subset(v, w)) {
            out.push(FieldDiff {
                path: format!("extra.{k}"),
                expected: Some(v.clone()),
                actual: a.cloned(),
            });
        }
    }
}

/// Compares `accepted` with one advertised option.
pub fn match_accepted(advertised: &Value, accepted: &Value, cfg: &MatchConfig) -> MatchResult {
    let (Some(adv), Some(acc)) = (advertised.as_object(), accepted.as_object()) else {
        return MatchResult::Mismatch(vec![FieldDiff {
            path: String::new(),
            expected: Some(advertised.clone()),
            actual: Some(accepted.clone()),
        }]);
    };
    let mut diffs = Vec::new();
    diff_core(adv, acc, &mut diffs);
    diff_extra(adv, acc, cfg, &mut diffs);
    if diffs.is_empty() {
        MatchResult::Match
    } else {
        MatchResult::Mismatch(diffs)
    }
}

/// Index of the first advertised option that `accepted` matches.
pub fn find_matching(advertised: &[Value], accepted: &Value, cfg: &MatchConfig) -> Option<usize> {
    advertised
        .iter()
        .position(|a| match_accepted(a, accepted, cfg).is_match())
}

/// A deliberate change to an advertised option, used to probe a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mutation {
    /// `network` replaced by one that is not advertised (OPT-011).
    UnknownNetwork,
    /// `asset` altered (OPT-012).
    UnknownAsset,
    /// `scheme` altered (OPT-013).
    OtherScheme,
    /// `amount` lowered (OPT-014): the underpayment case.
    LowerAmount,
    /// `payTo` altered (OPT-015).
    OtherPayTo,
    /// `maxTimeoutSeconds` changed (OPT-016).
    OtherTimeout,
    /// A server-declared string `extra` value changed (OPT-017).
    ChangedExtra,
    /// An `extra` key the server did not declare added (OPT-018).
    AdditiveExtra,
}

/// What a conforming server should do with a mutated `accepted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expectation {
    /// Refuse to treat it as an advertised option.
    Reject,
    /// Treat it as the advertised option.
    Accept,
}

impl Mutation {
    /// All mutations, in check-ID order.
    pub const ALL: [Mutation; 8] = [
        Mutation::UnknownNetwork,
        Mutation::UnknownAsset,
        Mutation::OtherScheme,
        Mutation::LowerAmount,
        Mutation::OtherPayTo,
        Mutation::OtherTimeout,
        Mutation::ChangedExtra,
        Mutation::AdditiveExtra,
    ];

    /// The catalogue check this mutation exercises.
    pub fn check_id(&self) -> &'static str {
        match self {
            Mutation::UnknownNetwork => "OPT-011",
            Mutation::UnknownAsset => "OPT-012",
            Mutation::OtherScheme => "OPT-013",
            Mutation::LowerAmount => "OPT-014",
            Mutation::OtherPayTo => "OPT-015",
            Mutation::OtherTimeout => "OPT-016",
            Mutation::ChangedExtra => "OPT-017",
            Mutation::AdditiveExtra => "OPT-018",
        }
    }

    /// Expected server behaviour (the oracle's verdict, by construction).
    pub fn expectation(&self) -> Expectation {
        match self {
            Mutation::AdditiveExtra => Expectation::Accept,
            _ => Expectation::Reject,
        }
    }

    /// The level of the check, for reporting.
    pub fn level(&self) -> Level {
        match self {
            Mutation::OtherTimeout | Mutation::ChangedExtra | Mutation::AdditiveExtra => {
                Level::Reference
            }
            _ => Level::Normative,
        }
    }
}

fn alter_last_char(s: &str) -> String {
    let mut chars: Vec<char> = s.chars().collect();
    match chars.last_mut() {
        Some(c) => *c = if *c == '0' { '1' } else { '0' },
        None => chars.push('x'),
    }
    chars.into_iter().collect()
}

/// Applies `m` to a copy of `advertised`. Returns `None` when the mutation
/// does not apply (no string `extra` value to change, not an object).
pub fn mutate(advertised: &Value, m: &Mutation, cfg: &MatchConfig) -> Option<Value> {
    let mut v = advertised.clone();
    let obj = v.as_object_mut()?;
    let text =
        |obj: &Map<String, Value>, k: &str| obj.get(k).and_then(Value::as_str).map(str::to_owned);
    match m {
        Mutation::UnknownNetwork => {
            let cur = text(obj, "network")?;
            let alt = if cur == "eip155:999999999" {
                "eip155:999999998"
            } else {
                "eip155:999999999"
            };
            obj.insert("network".into(), alt.into());
        }
        Mutation::UnknownAsset => {
            let cur = text(obj, "asset")?;
            obj.insert("asset".into(), alter_last_char(&cur).into());
        }
        Mutation::OtherScheme => {
            let cur = text(obj, "scheme")?;
            obj.insert("scheme".into(), format!("{cur}x").into());
        }
        Mutation::LowerAmount => {
            let cur = text(obj, "amount")?;
            let alt = if cur != "1" && cur != "0" { "1" } else { "2" };
            obj.insert("amount".into(), alt.into());
        }
        Mutation::OtherPayTo => {
            let cur = text(obj, "payTo")?;
            obj.insert("payTo".into(), alter_last_char(&cur).into());
        }
        Mutation::OtherTimeout => {
            let cur = obj.get("maxTimeoutSeconds")?.as_u64()?;
            obj.insert("maxTimeoutSeconds".into(), (cur + 1).into());
        }
        Mutation::ChangedExtra => {
            let extra = obj.get_mut("extra")?.as_object_mut()?;
            let key = extra
                .iter()
                .find(|(k, v)| v.is_string() && !cfg.dynamic_extra_fields.contains(k))
                .map(|(k, _)| k.clone())?;
            let cur = extra.get(&key)?.as_str()?.to_owned();
            extra.insert(key, format!("{cur}x").into());
        }
        Mutation::AdditiveExtra => {
            let extra = obj
                .entry("extra")
                .or_insert_with(|| Value::Object(Map::new()));
            extra
                .as_object_mut()?
                .insert("x402CompatProbe".into(), "1".into());
        }
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn opt() -> Value {
        json!({
            "scheme": "exact", "network": "eip155:2368", "amount": "1000",
            "asset": "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
            "payTo": "0x1111111111111111111111111111111111111111",
            "maxTimeoutSeconds": 60,
            "extra": {"name": "pieUSD", "version": "1"}
        })
    }
    fn cfg() -> MatchConfig {
        MatchConfig::default()
    }
    fn paths(r: &MatchResult) -> Vec<String> {
        match r {
            MatchResult::Match => vec![],
            MatchResult::Mismatch(d) => d.iter().map(|x| x.path.clone()).collect(),
        }
    }

    #[test]
    fn identical_and_reordered_objects_match() {
        assert!(match_accepted(&opt(), &opt(), &cfg()).is_match());
        let reordered: Value = serde_json::from_str(
            r#"{"extra":{"version":"1","name":"pieUSD"},"maxTimeoutSeconds":60,"payTo":"0x1111111111111111111111111111111111111111","asset":"0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A","amount":"1000","network":"eip155:2368","scheme":"exact"}"#,
        )
        .unwrap();
        assert!(match_accepted(&opt(), &reordered, &cfg()).is_match());
    }

    #[test]
    fn each_core_field_difference_is_reported_by_name() {
        for (key, val) in [
            ("scheme", json!("upto")),
            ("network", json!("eip155:2366")),
            ("amount", json!("999")),
            ("asset", json!("0x00")),
            ("payTo", json!("0x2222222222222222222222222222222222222222")),
            ("maxTimeoutSeconds", json!(61)),
        ] {
            let mut a = opt();
            a[key] = val;
            assert_eq!(
                paths(&match_accepted(&opt(), &a, &cfg())),
                vec![key.to_string()],
                "{key}"
            );
        }
    }

    #[test]
    fn address_case_is_significant_as_in_the_reference_server() {
        let mut adv = opt();
        adv["payTo"] = json!("0xAbCdEf1111111111111111111111111111111111");
        let mut acc = adv.clone();
        acc["payTo"] = json!("0xabcdef1111111111111111111111111111111111");
        assert_eq!(paths(&match_accepted(&adv, &acc, &cfg())), vec!["payTo"]);
    }

    #[test]
    fn added_or_removed_core_fields_do_not_match() {
        let mut a = opt();
        a["surprise"] = json!(1);
        assert_eq!(paths(&match_accepted(&opt(), &a, &cfg())), vec!["surprise"]);
        let mut a = opt();
        a.as_object_mut().unwrap().remove("payTo");
        assert_eq!(paths(&match_accepted(&opt(), &a, &cfg())), vec!["payTo"]);
    }

    #[test]
    fn numbers_compare_by_value() {
        let mut a = opt();
        a["maxTimeoutSeconds"] = json!(60.0);
        assert!(match_accepted(&opt(), &a, &cfg()).is_match());
        a["maxTimeoutSeconds"] = json!("60");
        assert!(!match_accepted(&opt(), &a, &cfg()).is_match());
    }

    #[test]
    fn extra_is_a_subset_match_clients_may_add_keys() {
        let mut a = opt();
        a["extra"]["facilitatorHint"] = json!("x");
        assert!(match_accepted(&opt(), &a, &cfg()).is_match());
        // changed or removed declared key does not
        let mut a = opt();
        a["extra"]["name"] = json!("USDC");
        assert_eq!(
            paths(&match_accepted(&opt(), &a, &cfg())),
            vec!["extra.name"]
        );
        let mut a = opt();
        a["extra"].as_object_mut().unwrap().remove("version");
        assert_eq!(
            paths(&match_accepted(&opt(), &a, &cfg())),
            vec!["extra.version"]
        );
        let mut a = opt();
        a.as_object_mut().unwrap().remove("extra");
        assert_eq!(
            paths(&match_accepted(&opt(), &a, &cfg())),
            vec!["extra.name", "extra.version"]
        );
    }

    #[test]
    fn nested_extra_objects_match_as_subsets_arrays_exactly() {
        let mut adv = opt();
        adv["extra"]["meta"] = json!({"a": 1, "list": [1, 2]});
        let mut acc = adv.clone();
        acc["extra"]["meta"] = json!({"a": 1, "list": [1, 2], "more": true});
        assert!(match_accepted(&adv, &acc, &cfg()).is_match());
        acc["extra"]["meta"] = json!({"a": 1, "list": [1, 2, 3]});
        assert_eq!(
            paths(&match_accepted(&adv, &acc, &cfg())),
            vec!["extra.meta"]
        );
    }

    #[test]
    fn dynamic_extra_fields_are_ignored_only_when_listed() {
        let mut adv = opt();
        adv["extra"]["feePayer"] = json!("A");
        let mut acc = adv.clone();
        acc["extra"]["feePayer"] = json!("B");
        assert!(!match_accepted(&adv, &acc, &cfg()).is_match());
        let c = MatchConfig {
            dynamic_extra_fields: vec!["feePayer".into()],
        };
        assert!(match_accepted(&adv, &acc, &c).is_match());
    }

    #[test]
    fn first_matching_option_wins_and_position_is_reported() {
        let mut second = opt();
        second["network"] = json!("eip155:2366");
        let list = vec![opt(), second.clone()];
        assert_eq!(find_matching(&list, &second, &cfg()), Some(1));
        assert_eq!(find_matching(&list, &opt(), &cfg()), Some(0));
        let dup = vec![opt(), opt()];
        assert_eq!(find_matching(&dup, &opt(), &cfg()), Some(0));
        let mut none = opt();
        none["amount"] = json!("1");
        assert_eq!(find_matching(&list, &none, &cfg()), None);
    }

    #[test]
    fn non_objects_never_match() {
        assert!(!match_accepted(&opt(), &json!("x"), &cfg()).is_match());
        assert!(!match_accepted(&json!(1), &opt(), &cfg()).is_match());
    }

    #[test]
    fn every_reject_mutation_is_rejected_by_the_oracle_and_additive_is_accepted() {
        let list = vec![opt()];
        for m in Mutation::ALL {
            let mutated =
                mutate(&opt(), &m, &cfg()).unwrap_or_else(|| panic!("{m:?} not applicable"));
            assert_ne!(mutated, opt(), "{m:?} changed nothing");
            let found = find_matching(&list, &mutated, &cfg()).is_some();
            assert_eq!(found, m.expectation() == Expectation::Accept, "{m:?}");
        }
    }

    #[test]
    fn mutations_that_cannot_apply_return_none() {
        let mut plain = opt();
        plain.as_object_mut().unwrap().remove("extra");
        assert!(mutate(&plain, &Mutation::ChangedExtra, &cfg()).is_none());
        // additive creates `extra` when absent
        assert!(mutate(&plain, &Mutation::AdditiveExtra, &cfg()).is_some());
        assert!(mutate(&json!("x"), &Mutation::LowerAmount, &cfg()).is_none());
        let only_dynamic = MatchConfig {
            dynamic_extra_fields: vec!["name".into(), "version".into()],
        };
        assert!(mutate(&opt(), &Mutation::ChangedExtra, &only_dynamic).is_none());
    }

    #[test]
    fn lower_amount_never_equals_the_original_for_small_amounts() {
        for amt in ["0", "1", "2", "1000"] {
            let mut o = opt();
            o["amount"] = json!(amt);
            let m = mutate(&o, &Mutation::LowerAmount, &cfg()).unwrap();
            assert_ne!(m["amount"], o["amount"], "{amt}");
        }
    }

    #[test]
    fn mutation_ids_and_levels_agree_with_the_catalogue() {
        for m in Mutation::ALL {
            let meta = crate::catalog::lookup(m.check_id()).expect("catalogued");
            assert_eq!(meta.level, m.level(), "{m:?}");
        }
    }
}
