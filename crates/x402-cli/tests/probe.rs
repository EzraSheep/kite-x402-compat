//! End-to-end tests of `probe` and `self-test` with the real binary.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Output};
use std::time::Duration;

use serde_json::{json, Value};
use x402_http::Url;
use x402_report::{Report, Status};
use x402_testkit::{Fault, RefConfig, RefServer};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kite-x402-compat"))
}

fn option() -> Value {
    json!({
        "scheme": "exact", "network": "eip155:2368", "amount": "1000",
        "asset": "0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A",
        "payTo": "0x1111111111111111111111111111111111111111",
        "maxTimeoutSeconds": 60, "extra": {"name": "pieUSD", "version": "1"}
    })
}

/// A free loopback port. The probe binds it a moment later.
fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn run(mut c: Command) -> Output {
    tokio::task::spawn_blocking(move || c.output().expect("run binary"))
        .await
        .unwrap()
}

/// A reference server that will talk to a mock facilitator on `port`.
async fn server(port: u16, faults: Vec<Fault>) -> RefServer {
    let mut cfg = RefConfig::new(
        vec![option()],
        Url::parse(&format!("http://127.0.0.1:{port}")).unwrap(),
    );
    cfg.facilitator_timeout = Duration::from_millis(400);
    cfg.faults = faults;
    RefServer::start(cfg).await.unwrap()
}

fn probe_cmd(srv: &RefServer, port: u16) -> Command {
    let mut c = bin();
    c.args([
        "probe",
        srv.resource_url().as_str(),
        "--yes-run-active-probes",
        "--allow-local",
        "--listen",
    ])
    .arg(format!("127.0.0.1:{port}"))
    .args(["--hang-wait", "1", "--format", "json"]);
    c
}

fn status_of(r: &Report, id: &str) -> Status {
    r.results
        .iter()
        .find(|x| x.id == id)
        .unwrap_or_else(|| panic!("no {id}"))
        .status
}

#[test]
fn probe_refuses_to_run_without_the_explicit_flag() {
    let out = bin()
        .args(["probe", "http://127.0.0.1:1/"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--yes-run-active-probes"));
}

#[test]
fn probe_rejects_bad_input_before_starting_anything() {
    for args in [
        vec!["probe", "not a url", "--yes-run-active-probes"],
        vec!["probe", "ftp://x/", "--yes-run-active-probes"],
        vec![
            "probe",
            "http://x/",
            "--yes-run-active-probes",
            "--method",
            "BAD METHOD",
        ],
        vec![
            "probe",
            "http://x/",
            "--yes-run-active-probes",
            "--listen",
            "0.0.0.0:0",
            "--start-timeout",
            "0",
        ],
    ] {
        assert_eq!(
            bin().args(&args).output().unwrap().status.code(),
            Some(2),
            "{args:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_conforming_server_passes_all_seventeen_active_checks() {
    let port = free_port();
    let srv = server(port, vec![]).await;
    let out = run(probe_cmd(&srv, port)).await;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{text}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = Report::from_json(&text).unwrap();
    assert_eq!(report.results.len(), 17);
    assert!(
        report.results.iter().all(|r| r.status == Status::Pass),
        "{:?}",
        report
            .results
            .iter()
            .filter(|r| r.status != Status::Pass)
            .collect::<Vec<_>>()
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("mock facilitator listening"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_ignores_the_amount_when_matching_exits_1_naming_opt_014() {
    let port = free_port();
    let srv = server(port, vec![Fault::IgnoreMatchField("amount")]).await;
    let out = run(probe_cmd(&srv, port)).await;
    assert_eq!(out.status.code(), Some(1));
    let report = Report::from_json(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert_eq!(status_of(&report, "OPT-014"), Status::Fail);
    assert_eq!(
        report
            .results
            .iter()
            .filter(|r| r.status == Status::Fail)
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn skip_flags_replace_a_probe_with_skip_results() {
    let port = free_port();
    let srv = server(port, vec![Fault::IgnoreMatchField("amount")]).await;
    let mut c = probe_cmd(&srv, port);
    c.arg("--skip-options");
    let out = run(c).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "the faulty option matching is not probed"
    );
    let report = Report::from_json(&String::from_utf8_lossy(&out.stdout)).unwrap();
    assert_eq!(status_of(&report, "OPT-014"), Status::Skip);
    assert_eq!(status_of(&report, "PAY-003"), Status::Pass);
}

#[tokio::test(flavor = "multi_thread")]
async fn when_nothing_could_run_the_exit_code_is_3_not_0() {
    // the target is local and --allow-local is missing: every check is skipped
    let port = free_port();
    let srv = server(port, vec![]).await;
    let mut c = bin();
    c.args([
        "probe",
        srv.resource_url().as_str(),
        "--yes-run-active-probes",
        "--listen",
    ])
    .arg(format!("127.0.0.1:{port}"));
    let out = run(c).await;
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("no active check could run"));
}

#[tokio::test(flavor = "multi_thread")]
async fn start_runs_the_command_with_the_facilitator_url_in_the_environment() {
    let port = free_port();
    let srv = server(port, vec![]).await;
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("env.txt");
    let mut c = probe_cmd(&srv, port);
    c.arg("--start").arg(format!(
        "printf '%s|%s' \"$X402_FACILITATOR_URL\" \"$FACILITATOR_URL\" > '{}'; sleep 30",
        marker.display()
    ));
    let out = run(c).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let url = format!("http://127.0.0.1:{port}");
    assert_eq!(
        std::fs::read_to_string(marker).unwrap(),
        format!("{url}|{url}")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_command_that_dies_is_reported_as_a_usage_error() {
    let port = free_port();
    let dead = free_port(); // nothing listens here
    let mut c = bin();
    c.args([
        "probe",
        &format!("http://127.0.0.1:{dead}/paid"),
        "--yes-run-active-probes",
        "--allow-local",
        "--start",
        "exit 7",
        "--listen",
    ])
    .arg(format!("127.0.0.1:{port}"));
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("exited early"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_command_whose_server_never_answers_times_out() {
    let port = free_port();
    let dead = free_port();
    let mut c = bin();
    c.args([
        "probe",
        &format!("http://127.0.0.1:{dead}/paid"),
        "--yes-run-active-probes",
        "--allow-local",
        "--start",
        "sleep 30",
        "--start-timeout",
        "1",
        "--listen",
    ])
    .arg(format!("127.0.0.1:{port}"));
    let out = run(c).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("did not answer within 1 s"));
}

#[tokio::test(flavor = "multi_thread")]
async fn self_test_passes_and_reports_every_case_in_json() {
    let mut c = bin();
    c.args(["self-test", "--format", "json"]);
    let out = run(c).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["total"], 26);
    assert_eq!(v["ok"], 26);
    assert!(v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c["ok"] == true));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn start_stops_the_whole_process_tree_when_the_probe_ends() {
    let port = free_port();
    let srv = server(port, vec![]).await;
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("pid");
    let mut c = probe_cmd(&srv, port);
    // `exec sleep` makes the long-running process the grandchild of our shell wrapper
    c.arg("--start").arg(format!(
        "echo $$ > '{}'; sleep 60 & wait",
        pid_file.display()
    ));
    let started = std::time::Instant::now();
    let out = run(c).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "the run must not wait for the started command"
    );
    let pid: i32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // `ps -g` lists the process group; a defunct (zombie) entry is already dead
    // and only waits for a reaper, which a container may not have.
    #[cfg(target_os = "linux")]
    {
        let mut gone = false;
        for _ in 0..30 {
            let ps = Command::new("ps")
                .args(["-o", "stat=", "-g", &pid.to_string()])
                .output()
                .unwrap();
            let listing = String::from_utf8_lossy(&ps.stdout).into_owned();
            if listing
                .lines()
                .all(|l| l.trim().is_empty() || l.trim_start().starts_with('Z'))
            {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(gone, "the started process group {pid} is still running");
    }
    #[cfg(not(target_os = "linux"))]
    let _ = pid;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_started_servers_stdout_does_not_pollute_the_json_report() {
    let port = free_port();
    let srv = server(port, vec![]).await;
    let mut c = probe_cmd(&srv, port);
    c.arg("--start").arg("echo NOISE-FROM-THE-SERVER; sleep 30");
    let out = run(c).await;
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("NOISE-FROM-THE-SERVER"));
    assert!(Report::from_json(&text).is_ok());
}
