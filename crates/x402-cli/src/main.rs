//! `kite-x402-compat` command line entry point.
//!
//! Exit codes: 0 all good, 1 a check failed (or warned with `--strict`),
//! 2 usage or input error, 3 the tool itself could not complete checks.

mod output;

use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};
use x402_http::cors;
use x402_http::inspect::{self, Kind};
use x402_http::{ClientConfig, Method, ResourceOptions, Url};
use x402_report::{exit_code, ReportBuilder};

use output::{emit, Format};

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
    /// Check a facilitator by calling GET <URL>/supported (read-only).
    Facilitator(FacilitatorArgs),
    /// Check a saved header value or JSON object offline (no network).
    Inspect(InspectArgs),
}

#[derive(Debug, Args)]
struct OutputArgs {
    /// Report format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Write the report to this file instead of stdout.
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Treat warnings as failures (exit 1).
    #[arg(long)]
    strict: bool,
}

#[derive(Debug, Args)]
struct NetArgs {
    /// Per-request timeout in seconds.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=120))]
    timeout: u64,
    /// Allow loopback / private / link-local targets (local development only).
    #[arg(long)]
    allow_local: bool,
}

impl NetArgs {
    fn client(&self) -> ClientConfig {
        ClientConfig {
            allow_local: self.allow_local,
            timeout: Duration::from_secs(self.timeout),
            ..ClientConfig::default()
        }
    }
}

#[derive(Debug, Args)]
struct FacilitatorArgs {
    /// Base URL of the facilitator, the prefix that serves /supported
    /// (for example https://host/v2).
    url: String,
    #[command(flatten)]
    net: NetArgs,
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
            let inspection = x402_http::inspect_resource(&url, &opts).await;
            let mut b = ReportBuilder::new("resource", url.as_str());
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
            let report = b.finish(started.elapsed().as_millis() as u64);
            emit(&report, a.out.format, a.out.output.as_deref())?;
            Ok(exit_code(&report, a.out.strict))
        }
        Command::Facilitator(a) => {
            let url = Url::parse(&a.url).map_err(|e| format!("invalid URL {:?}: {e}", a.url))?;
            x402_http::guard::validate_url(&url).map_err(|e| e.to_string())?;
            let inspection = x402_http::inspect_facilitator(&url, &a.net.client()).await;
            let mut b = ReportBuilder::new("facilitator", url.as_str());
            b.extend(inspection.results);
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
