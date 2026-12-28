//! Loading profiles and turning them into report sections.

use std::collections::BTreeMap;
use std::io::Read;

use x402_core::profile::builtin_names;
use x402_core::Profile;
use x402_http::kite;
use x402_http::{ClientConfig, Url};
use x402_report::TestResult;

use crate::args::ProfileArgs;

const MAX_PROFILE_BYTES: u64 = 64 * 1024;

/// Resolves `--profile`: a built-in name first, else a file path.
pub fn load(name_or_path: &str) -> Result<Profile, String> {
    if let Some(p) = Profile::builtin(name_or_path) {
        return Ok(p);
    }
    let path = std::path::Path::new(name_or_path);
    if !path.is_file() {
        return Err(format!(
            "{name_or_path:?} is neither a built-in profile ({}) nor a readable file",
            builtin_names().join(", ")
        ));
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_PROFILE_BYTES + 1).read_to_string(&mut text))
        .map_err(|e| format!("cannot read {name_or_path}: {e}"))?;
    if text.len() as u64 > MAX_PROFILE_BYTES {
        return Err(format!(
            "{name_or_path} is larger than {MAX_PROFILE_BYTES} bytes"
        ));
    }
    Profile::from_toml(&text).map_err(|e| format!("{name_or_path}: {e}"))
}

/// Parses `--rpc-url NETWORK=URL` values; each network must belong to the profile.
pub fn rpc_overrides(
    profile: &Profile,
    values: &[String],
) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for v in values {
        let (network, url) = v
            .split_once('=')
            .ok_or_else(|| format!("--rpc-url {v:?}: expected NETWORK=URL"))?;
        if profile.network(network).is_none() {
            let known: Vec<&str> = profile.networks.iter().map(|n| n.id.as_str()).collect();
            return Err(format!(
                "--rpc-url: {network:?} is not a network of profile {} ({})",
                profile.name,
                known.join(", ")
            ));
        }
        let parsed = Url::parse(url).map_err(|e| format!("--rpc-url {url:?}: {e}"))?;
        x402_http::guard::validate_url(&parsed).map_err(|e| format!("--rpc-url {url:?}: {e}"))?;
        map.insert(network.to_owned(), url.to_owned());
    }
    Ok(map)
}

/// A loaded profile plus the RPC settings.
pub struct Loaded {
    /// The profile.
    pub profile: Profile,
    /// Whether `--check-rpc` was given.
    pub check_rpc: bool,
    /// RPC URL overrides.
    pub overrides: BTreeMap<String, String>,
}

/// Loads everything `--profile` implies; `None` when no profile was asked for.
pub fn prepare(a: &ProfileArgs) -> Result<Option<Loaded>, String> {
    let Some(name) = &a.profile else {
        return Ok(None);
    };
    let profile = load(name)?;
    let overrides = rpc_overrides(&profile, &a.rpc_urls)?;
    Ok(Some(Loaded {
        profile,
        check_rpc: a.check_rpc,
        overrides,
    }))
}

/// The RPC results, or SKIPs saying why they did not run.
pub async fn rpc_section(l: &Loaded, client: &ClientConfig) -> Vec<TestResult> {
    if l.check_rpc {
        kite::rpc_results(&l.profile, client, &l.overrides).await
    } else {
        kite::skipped_results(
            &["KITE-008", "KITE-009", "KITE-010", "KITE-011"],
            "--check-rpc not given (the RPC checks are opt-in)",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_names_resolve_and_unknown_names_list_the_choices() {
        assert_eq!(load("kite-testnet").unwrap().name, "kite-testnet");
        let e = load("kite-devnet").unwrap_err();
        assert!(
            e.contains("kite-testnet") && e.contains("kite-mainnet"),
            "{e}"
        );
    }

    #[test]
    fn rpc_overrides_must_name_a_profile_network_and_a_real_url() {
        let p = load("kite-testnet").unwrap();
        let ok = rpc_overrides(&p, &["eip155:2368=http://127.0.0.1:8545".into()]).unwrap();
        assert_eq!(ok["eip155:2368"], "http://127.0.0.1:8545");
        for bad in [
            "eip155:2368",
            "eip155:1=http://x",
            "eip155:2368=not a url",
            "eip155:2368=ftp://x",
        ] {
            assert!(rpc_overrides(&p, &[bad.into()]).is_err(), "{bad}");
        }
    }
}
