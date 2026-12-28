//! `kite-x402-compat` command line entry point.
//!
//! Exit codes: 0 all good, 1 a check failed (or warned with `--strict`),
//! 2 usage or input error, 3 the tool itself could not complete checks.

mod args;
mod output;
mod probe;
mod profile_cmd;
mod selftest_cmd;

use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use clap::{Args, Parser, Subcommand, ValueEnum};
use x402_http::inspect::{self, Kind};
use x402_http::{cors, kite};
use x402_http::{Method, ResourceOptions, Url};
use x402_report::{exit_code, ReportBuilder};

use args::{NetArgs, OutputArgs, ProfileArgs};
use output::emit;

/// Black-box compatibility test kit for x402 V2 services, with a Kite profile.
#[derive(Debug, Parser)]
#[command(name = "kite-x402-compat", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check a resource server with one unpaid request (nothing is signed or paid).
    Resource(ResourceArgs),
    /// Actively probe a server you run locally: option matching and the payment
    /// lifecycle, against a mock facilitator (synthetic payments only).
    Probe(probe::ProbeArgs),
    /// Prove the active checks can fail: run them against built-to-fail servers.
    SelfTest(selftest_cmd::SelfTestArgs),
    /// Check a facilitator by calling GET <URL>/supported (read-only).
    Facilitator(FacilitatorArgs),
    /// Check a saved header value or JSON object offline (no network).
    Inspect(InspectArgs),
}

#[derive(Debug, Args)]
struct FacilitatorArgs {
    /// Base URL of the facilitator, the prefix that serves /supported (for
    /// example https://host/v2). Optional with --profile: the profile's
    /// facilitator_url is used.
    url: Option<String>,
    #[command(flatten)]
    net: NetArgs,
    #[command(flatten)]
    profile: ProfileArgs,
    #[command(flatten)]
    out: OutputArgs,
}

#[derive(Debug, Args)]
struct ResourceArgs {
    /// URL of the protected resource.
    url: String,
    /// HTTP method of the unpaid request.
    #[arg(long, default_value = "GET")]
    method: String,
    #[command(flatten)]
    net: NetArgs,
    /// Also run the browser (CORS) checks: one extra OPTIONS preflight. Use it
    /// for servers meant to be called from a browser page.
    #[arg(long)]
    cors: bool,
    /// Browser origin to impersonate for --cors.
    #[arg(long, default_value = "https://app.example", requires = "cors")]
    origin: String,
    /// Extra request header the client's SDK sends; the preflight must allow
    /// it too (repeatable, e.g. --preflight-header access-control-expose-headers).
    #[arg(long = "preflight-header", value_name = "NAME", requires = "cors")]
    preflight_headers: Vec<String>,
    #[command(flatten)]
    profile: ProfileArgs,
    #[command(flatten)]
    out: OutputArgs,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KindArg {
    /// Detect from the fields present.
    Auto,
    /// PaymentRequired (PAYMENT-REQUIRED header / 402 body).
    PaymentRequired,
    /// PaymentPayload (PAYMENT-SIGNATURE header).
    PaymentPayload,
    /// SettlementResponse (PAYMENT-RESPONSE header).
    Settlement,
    /// Facilitator GET /supported body.
    Supported,
}

impl KindArg {
    fn kind(self) -> Option<Kind> {
        match self {
            KindArg::Auto => None,
            KindArg::PaymentRequired => Some(Kind::PaymentRequired),
            KindArg::PaymentPayload => Some(Kind::PaymentPayload),
            KindArg::Settlement => Some(Kind::Settlement),
            KindArg::Supported => Some(Kind::Supported),
        }
    }
}

#[derive(Debug, Args)]
struct InspectArgs {
    /// File containing a header value or JSON ('-' reads stdin).
    file: PathBuf,
    /// What the object is.
    #[arg(long, value_enum, default_value_t = KindArg::Auto)]
    kind: KindArg,
    #[command(flatten)]
    out: OutputArgs,
}

const MAX_INPUT_BYTES: u64 = 1024 * 1024;

fn read_input(path: &PathBuf) -> Result<String, String> {
    let mut text = String::new();
    if path.as_os_str() == "-" {
        std::io::stdin()
            .take(MAX_INPUT_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read stdin: {e}"))?;
    } else {
        let f = std::fs::File::open(path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        f.take(MAX_INPUT_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    }
    if text.len() as u64 > MAX_INPUT_BYTES {
        return Err(format!("input is larger than {MAX_INPUT_BYTES} bytes"));
    }
    Ok(text)
}

async fn run(cli: Cli) -> Result<i32, String> {
    let started = Instant::now();
    match cli.command {
        Command::Resource(a) => {
            let url = Url::parse(&a.url).map_err(|e| format!("invalid URL {:?}: {e}", a.url))?;
            x402_http::guard::validate_url(&url).map_err(|e| e.to_string())?;
            let method = Method::from_bytes(a.method.to_ascii_uppercase().as_bytes())
                .map_err(|_| format!("invalid HTTP method {:?}", a.method))?;
            let opts = ResourceOptions {
                method,
                client: a.net.client(),
            };
            let origin = if a.cors {
                Some(cors::normalize_origin(&a.origin)?)
            } else {
                None
            };
            let loaded = profile_cmd::prepare(&a.profile)?;
            let inspection = x402_http::inspect_resource(&url, &opts).await;
            let mut b = ReportBuilder::new("resource", url.as_str());
            if let Some(l) = &loaded {
                b = b.profile(l.profile.name.clone());
            }
            b.extend(inspection.results);
            match origin {
                Some(origin) => {
                    let copts = cors::CorsOptions {
                        origin,
                        method: opts.method.clone(),
                        extra_request_headers: a.preflight_headers.clone(),
                    };
                    b.extend(cors::inspect_cors(&url, &opts.client, &copts).await);
                }
                None => b.extend(cors::skipped_results(
                    "--cors not given (browser checks are opt-in)",
                )),
            }
            match &loaded {
                Some(l) => {
                    b.push(kite::profile_loaded_result(&l.profile));
                    b.extend(kite::resource_results(
                        &l.profile,
                        inspection.payment_required.as_ref(),
                    ));
                    b.extend(profile_cmd::rpc_section(l, &opts.client).await);
                }
                None => b.extend(kite::skipped_results(
                    &[
                        "KITE-001", "KITE-002", "KITE-003", "KITE-004", "KITE-005", "KITE-006",
                        "KITE-008", "KITE-009", "KITE-010", "KITE-011",
                    ],
                    "--profile not given",
                )),
            }
            let report = b.finish(started.elapsed().as_millis() as u64);
            emit(&report, a.out.format, a.out.output.as_deref())?;
            Ok(exit_code(&report, a.out.strict))
        }
        Command::Probe(a) => {
            let run = probe::run(&a, started).await?;
            emit(&run.report, a.out.format, a.out.output.as_deref())?;
            if run.nothing_ran {
                eprintln!("error: no active check could run; see the SKIP reasons above");
                return Ok(3);
            }
            Ok(exit_code(&run.report, a.out.strict))
        }
        Command::SelfTest(a) => selftest_cmd::run(&a).await,
        Command::Facilitator(a) => {
            let loaded = profile_cmd::prepare(&a.profile)?;
            let raw = match (&a.url, &loaded) {
                (Some(u), _) => u.clone(),
                (None, Some(l)) => l.profile.facilitator_url.clone().ok_or_else(|| {
                    format!(
                        "profile {} has no facilitator_url; pass the facilitator URL",
                        l.profile.name
                    )
                })?,
                (None, None) => {
                    return Err(
                        "a facilitator URL is required (or --profile with a facilitator_url)"
                            .to_owned(),
                    );
                }
            };
            let url = Url::parse(&raw).map_err(|e| format!("invalid URL {raw:?}: {e}"))?;
            x402_http::guard::validate_url(&url).map_err(|e| e.to_string())?;
            let client = a.net.client();
            let inspection = x402_http::inspect_facilitator(&url, &client).await;
            let mut b = ReportBuilder::new("facilitator", url.as_str());
            if let Some(l) = &loaded {
                b = b.profile(l.profile.name.clone());
            }
            b.extend(inspection.results);
            match &loaded {
                Some(l) => {
                    b.push(kite::profile_loaded_result(&l.profile));
                    b.extend(kite::facilitator_results(
                        &l.profile,
                        inspection.supported.as_ref(),
                    ));
                    b.extend(profile_cmd::rpc_section(l, &client).await);
                }
                None => b.extend(kite::skipped_results(
                    &[
                        "KITE-001", "KITE-007", "KITE-008", "KITE-009", "KITE-010", "KITE-011",
                    ],
                    "--profile not given",
                )),
            }
            let report = b.finish(started.elapsed().as_millis() as u64);
            emit(&report, a.out.format, a.out.output.as_deref())?;
            Ok(exit_code(&report, a.out.strict))
        }
        Command::Inspect(a) => {
            let text = read_input(&a.file)?;
            let mut b = ReportBuilder::new("inspect", &a.file.display().to_string());
            b.extend(inspect::inspect(&text, a.kind.kind()));
            let report = b.finish(started.elapsed().as_millis() as u64);
            emit(&report, a.out.format, a.out.output.as_deref())?;
            Ok(exit_code(&report, a.out.strict))
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(3)),
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}
