//! The `probe` command: active checks against a server the user runs.
//!
//! A mock facilitator is started on a loopback port; the server under test must
//! be configured to use it (`--start` does that through environment variables).
//! Only synthetic payments are sent: nothing is signed and nothing can move funds.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use clap::Args;
use serde_json::json;
use tokio::process::{Child, Command};
use x402_core::matching::MatchConfig;
use x402_http::{fetch, FetchError, Method, Request, Url};
use x402_report::{Report, ReportBuilder, Status};
use x402_testkit::{
    probe_lifecycle, probe_options, LifecycleProbe, MockFacilitator, OptionProbe, LIFECYCLE_CHECKS,
    OPTION_PROBE_CHECKS,
};

use crate::args::{NetArgs, OutputArgs};

/// Flags of `probe`.
#[derive(Debug, Args)]
pub struct ProbeArgs {
    /// URL of the protected resource of the server under test.
    pub url: String,
    /// Confirm that you understand this sends synthetic payment requests to the
    /// target (required).
    #[arg(long)]
    pub yes_run_active_probes: bool,
    /// Loopback address of the mock facilitator the server must be configured to use.
    #[arg(long, default_value = "127.0.0.1:4021")]
    pub listen: SocketAddr,
    /// Shell command that starts the server under test. It gets the mock
    /// facilitator URL in X402_FACILITATOR_URL and FACILITATOR_URL, and is
    /// stopped when the probe ends.
    #[arg(long, value_name = "COMMAND")]
    pub start: Option<String>,
    /// Seconds to wait for the --start command to answer HTTP.
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=600))]
    pub start_timeout: u64,
    /// HTTP method of the requests.
    #[arg(long, default_value = "GET")]
    pub method: String,
    /// Seconds to wait for an answer while the mock facilitator hangs (PAY-006).
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u64).range(1..=60))]
    pub hang_wait: u64,
    /// `extra` key the scheme treats as dynamic, ignored when matching (repeatable).
    #[arg(long = "dynamic-extra", value_name = "NAME")]
    pub dynamic_extra: Vec<String>,
    /// Do not run the option-matching probe (OPT-010..018).
    #[arg(long)]
    pub skip_options: bool,
    /// Do not run the lifecycle probe (PAY-001..008).
    #[arg(long)]
    pub skip_lifecycle: bool,
    #[command(flatten)]
    pub net: NetArgs,
    #[command(flatten)]
    pub out: OutputArgs,
}

/// A finished probe run.
pub struct ProbeRun {
    /// The report.
    pub report: Report,
    /// True when no check reached a verdict (everything was skipped).
    pub nothing_ran: bool,
}

/// The server under test. Dropping it stops the whole process tree.
///
/// `sh -c "<command>"` usually starts the real server as a grandchild; killing
/// only the shell would leave that server running and holding our output pipes
/// open. So the command gets its own process group and the group is signalled.
struct Target(Child);

impl Drop for Target {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pid) = self.0.id() {
            // `kill` is a shell builtin, so this needs no external binary. A
            // negative pid addresses the process group. `-s TERM --` is the
            // spelling both dash and bash accept (`kill -TERM -- -pid` fails in dash).
            let _ = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("kill -s TERM -- -{pid}"))
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        let _ = self.0.start_kill();
    }
}

async fn start_target(cmd: &str, facilitator: &Url) -> Result<Target, String> {
    let url = facilitator.as_str().trim_end_matches('/').to_owned();
    let mut c = if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.arg("/C").arg(cmd);
        c
    } else {
        let mut c = Command::new("sh");
        c.arg("-c").arg(cmd);
        c
    };
    c.env("X402_FACILITATOR_URL", &url)
        .env("FACILITATOR_URL", &url)
        // stdout is the report channel: the server's own stdout must not mix into it.
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(unix)]
    c.process_group(0);
    c.spawn()
        .map(Target)
        .map_err(|e| format!("cannot run the --start command: {e}"))
}

async fn wait_ready(child: &mut Target, resource: &Url, a: &ProbeArgs) -> Result<(), String> {
    let client = x402_http::ClientConfig {
        timeout: Duration::from_secs(2),
        max_redirects: 0,
        ..a.net.client()
    };
    let deadline = Instant::now() + Duration::from_secs(a.start_timeout);
    loop {
        if let Ok(Some(status)) = child.0.try_wait() {
            return Err(format!(
                "the --start command exited early ({status}) before the server answered"
            ));
        }
        match fetch(&client, Request::get(resource.clone())).await {
            Ok(_) => return Ok(()),
            Err(FetchError::Connect(_) | FetchError::Timeout) => {}
            Err(e) => return Err(e.to_string()),
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "the server did not answer within {} s of --start",
                a.start_timeout
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Runs the active probes.
pub async fn run(a: &ProbeArgs, started: Instant) -> Result<ProbeRun, String> {
    if !a.yes_run_active_probes {
        return Err("`probe` sends synthetic payment requests to the target and makes it call a mock facilitator. \
                    Run it only against a server you operate, then pass --yes-run-active-probes"
            .to_owned());
    }
    let resource = Url::parse(&a.url).map_err(|e| format!("invalid URL {:?}: {e}", a.url))?;
    x402_http::guard::validate_url(&resource).map_err(|e| e.to_string())?;
    let method = Method::from_bytes(a.method.to_ascii_uppercase().as_bytes())
        .map_err(|_| format!("invalid HTTP method {:?}", a.method))?;

    let fac = MockFacilitator::start(
        a.listen,
        json!({"kinds": [], "extensions": [], "signers": {}}),
    )
    .await
    .map_err(|e| format!("cannot start the mock facilitator on {}: {e}", a.listen))?;
    eprintln!(
        "mock facilitator listening on {} (configure the server under test to use it)",
        fac.url()
    );

    let mut target = match &a.start {
        Some(cmd) => {
            let mut t = start_target(cmd, &fac.url()).await?;
            wait_ready(&mut t, &resource, a).await?;
            Some(t)
        }
        None => None,
    };

    let client = a.net.client();
    let mut b = ReportBuilder::new("probe", resource.as_str());
    if a.skip_options {
        b.extend(x402_testkit::probe_options::skipped_results(
            "skipped by --skip-options",
        ));
    } else {
        let probe = OptionProbe {
            resource: resource.clone(),
            method: method.clone(),
            client: client.clone(),
            facilitator: &fac,
            match_cfg: MatchConfig {
                dynamic_extra_fields: a.dynamic_extra.clone(),
            },
        };
        b.extend(probe_options(&probe).await.results);
    }
    if a.skip_lifecycle {
        b.extend(x402_testkit::probe_lifecycle::skipped_results(
            "skipped by --skip-lifecycle",
        ));
    } else {
        let probe = LifecycleProbe {
            resource: resource.clone(),
            method,
            client,
            facilitator: &fac,
            hang_wait: Duration::from_secs(a.hang_wait),
        };
        b.extend(probe_lifecycle(&probe).await.results);
    }
    drop(target.take()); // stops the server under test
    let report = b.finish(started.elapsed().as_millis() as u64);
    let verdicts = report
        .results
        .iter()
        .filter(|r| matches!(r.status, Status::Pass | Status::Fail | Status::Warn))
        .count();
    debug_assert_eq!(
        report.results.len(),
        OPTION_PROBE_CHECKS.len() + LIFECYCLE_CHECKS.len()
    );
    Ok(ProbeRun {
        nothing_ran: verdicts == 0 && !(a.skip_options && a.skip_lifecycle),
        report,
    })
}
