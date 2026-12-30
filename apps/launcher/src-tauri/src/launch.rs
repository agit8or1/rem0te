use crate::report::{self, ConfigOutcome, Report, Reporter};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{Duration, Instant};
use tauri::AppHandle;
use url::Url;

#[derive(Debug, Serialize)]
pub struct LaunchResult {
    #[serde(rename = "rustdeskId")]
    pub rustdesk_id: String,
}

#[derive(Debug, Deserialize)]
struct ValidateResponse {
    success: bool,
    data: Option<ValidateData>,
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ValidateData {
    #[serde(rename = "targetRustdeskId")]
    target_rustdesk_id: Option<String>,
    /// `host=…,key=…,api=,relay=…,` (plain text) for `rustdesk --config`. Applied
    /// before connecting so the deep link works on a RustDesk that has never
    /// been pointed at this server. None when the platform has no relay host
    /// configured — then we connect with whatever the client already has.
    #[serde(rename = "rustdeskConfig")]
    rustdesk_config: Option<String>,
    /// 0.200.0 (§195): the host this server's hbbs and hbbr listen on, which
    /// the launcher probes (TCP 21116 and 21117). From this server, never
    /// from the link.
    #[serde(rename = "relayHost")]
    relay_host: Option<String>,
    /// 0.200.0 (§195): the report credential for this link's one session: five
    /// minutes, for POST /launcher/report only. Absent when the link names no
    /// session, or the server is older.
    #[serde(rename = "reportToken")]
    report_token: Option<String>,
    // `sessionId` is also returned, but the launcher no longer needs it: the
    // server records the session event itself at validation time. Serde
    // ignores response fields we do not declare.
}

/// The one server this launcher will talk to.
///
/// `REM0TE_API_BASE` is baked in at build time; a debug build falls back to the
/// local dev API. Without either, the launcher refuses to act on any link at
/// all, which is the right failure: it cannot tell a real server from a
/// hostile one.
fn allowed_api_base() -> Option<String> {
    if let Some(base) = option_env!("REM0TE_API_BASE") {
        let trimmed = base.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if cfg!(debug_assertions) {
        return Some("http://localhost:3001".to_string());
    }
    None
}

/// Scheme, host and port all equal — the parts that decide who receives the
/// token. Paths and credentials are deliberately not part of the comparison
/// because the configured base is what actually gets used.
fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Parse a `reboot-remote://launch#token=<jwt>&api=<url>` deep link,
/// validate the token with the API, spawn RustDesk, and return the peer ID.
/// Token is passed in the URL fragment so it is never sent to any server or
/// recorded in proxy / server access logs.
pub async fn handle_launch_url(
    url_str: &str,
    app: AppHandle,
) -> Result<LaunchResult, String> {
    let url = Url::parse(url_str).map_err(|e| format!("Invalid URL: {e}"))?;

    // Parse key=value pairs from the fragment (#token=...&api=...)
    let fragment = url.fragment().unwrap_or("");
    let params: std::collections::HashMap<String, String> =
        form_urlencoded::parse(fragment.as_bytes())
            .into_owned()
            .collect();

    let token = params
        .get("token")
        .cloned()
        .ok_or_else(|| "Missing token parameter".to_string())?;

    // The API base is this launcher's, not the link's.
    //
    // It used to be taken straight from the fragment, and any web page can
    // invoke a custom scheme: `reboot-remote://launch#token=…&api=https://evil`
    // handed the technician's launcher token to that host as a bearer
    // credential, and its reply then chose the `rustdeskConfig` applied below —
    // repointing the technician's RustDesk at an attacker's rendezvous and
    // relay server. A link may name the configured server or nothing at all.
    let allowed = allowed_api_base().ok_or_else(|| {
        "This launcher was built without a server address (REM0TE_API_BASE). \
         Download a fresh launcher from your Rem0te server."
            .to_string()
    })?;
    let allowed_url = Url::parse(&allowed)
        .map_err(|e| format!("Launcher is misconfigured: {allowed} is not a valid URL ({e})"))?;

    if let Some(requested) = params.get("api") {
        let candidate = Url::parse(requested)
            .map_err(|e| format!("That link's server address is not a valid URL: {e}"))?;
        if !same_origin(&candidate, &allowed_url) {
            return Err(format!(
                "That link points at {}, which is not the server this launcher is set up for ({}). \
                 Not opening it.",
                candidate.host_str().unwrap_or("an unknown host"),
                allowed_url.host_str().unwrap_or("its configured server"),
            ));
        }
    }
    let api_base = allowed;

    // Validate token with API
    let validate_url = format!("{}/api/v1/launcher/validate", api_base.trim_end_matches('/'));
    let client = reqwest::Client::new();
    let resp = client
        .get(&validate_url)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|e| format!("Failed to reach API: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("API returned status {}", resp.status()));
    }

    let body: ValidateResponse = resp
        .json()
        .await
        .map_err(|e| format!("Invalid API response: {e}"))?;

    if !body.success {
        return Err(body.message.unwrap_or_else(|| "Token validation failed".into()));
    }

    let data = body.data.ok_or_else(|| "No data in response".to_string())?;
    let rustdesk_id = data
        .target_rustdesk_id
        .ok_or_else(|| "No target RustDesk ID".to_string())?;

    // 0.200.0 (§195): reports go to this launcher's own server only, with the
    // credential redemption just handed out, about this session only.
    let reporter = report::report_token(data.report_token.as_deref())
        .and_then(|t| Reporter::new(&api_base, t));
    let probe_host = report::probe_host(data.relay_host.as_deref()).map(str::to_string);

    // Spawn RustDesk
    match spawn_rustdesk(&rustdesk_id, data.rustdesk_config.as_deref(), app.clone()).await {
        Err(e) => {
            if let Some(r) = &reporter {
                r.send(&Report::start_failed(&e)).await;
            }
            return Err(e);
        }
        Ok((config, child)) => {
            if let Some(r) = &reporter {
                observe(r, config, child, probe_host.as_deref()).await;
            }
        }
    }

    // Redemption itself is recorded server-side by /launcher/validate (the
    // launcher acknowledged its link). Everything after it goes through
    // `observe` with the report credential (0.200, §195).
    //
    // This used to POST `client_opened` to /sessions/:id/events with the
    // launcher token as a bearer credential, which could never succeed: that
    // route is behind JwtAuthGuard and a launcher token is signed with
    // LAUNCHER_TOKEN_SECRET, not JWT_SECRET. Because the result was
    // discarded, it failed silently on every launch and sessions never left
    // PENDING. The report credential is its own, for its own route.

    Ok(LaunchResult { rustdesk_id })
}

/// Locate the RustDesk binary.
///
/// The bare name went first and matched unconditionally — the closure returned
/// `true` for anything without a path separator — so `find` never reached a
/// single one of the absolute paths below it. On a normal Windows install
/// RustDesk is not on PATH, so the spawn failed with "program not found" while
/// `C:\Program Files\RustDesk\rustdesk.exe` sat there untried. Real paths are
/// checked first now, and the bare name is the last resort it was meant to be.
fn find_rustdesk() -> &'static str {
    const ABSOLUTE: &[&str] = &[
        r"C:\Program Files\RustDesk\rustdesk.exe",
        r"C:\Program Files (x86)\RustDesk\rustdesk.exe",
        "/Applications/RustDesk.app/Contents/MacOS/RustDesk",
        "/usr/bin/rustdesk",
        "/usr/local/bin/rustdesk",
    ];

    ABSOLUTE
        .iter()
        .find(|p| Path::new(p).exists())
        .copied()
        // Nothing at a known location: fall back to PATH and let the spawn
        // report the failure if it is not there either.
        .unwrap_or("rustdesk")
}

/// 0.200.0 (§195): report what the launcher can see after starting RustDesk, in
/// one bounded pass (about `report::WATCH`, at most `WATCH` + two `SEND`s):
/// that it started, what `--config` did, whether hbbs and hbbr answer a TCP
/// connect from here, and whether the process was still running or had
/// exited (with its code) when the watch ended. Not a connection: RustDesk
/// does not tell the program that started it whether it connected, whether
/// the person at the device was asked or answered, or when the session ends.
async fn observe(r: &Reporter, config: ConfigOutcome, mut child: tokio::process::Child, host: Option<&str>) {
    let started = Instant::now();
    let opened = Report::ClientOpened { config };
    let watch = async {
        // Ok(None): still running; Ok(Some(code)): exited; Err: could not tell.
        let exit = match tokio::time::timeout(report::WATCH, child.wait()).await {
            Ok(Ok(status)) => Ok(Some(status.code())),
            Ok(Err(_)) => Err(()),
            Err(_) => Ok(None),
        };
        (exit, started.elapsed())
    };
    let probes = async {
        match host {
            Some(h) => tokio::join!(report::probe(h, report::RENDEZVOUS_PORT), report::probe(h, report::RELAY_PORT)),
            // No relay host from the server: nothing to probe, nothing said.
            None => (true, true),
        }
    };
    let (_, (exit, elapsed), (hbbs_ok, hbbr_ok)) = tokio::join!(r.send(&opened), watch, probes);
    // Dropping the handle leaves RustDesk running (kill_on_drop is off).
    drop(child);
    tokio::join!(
        send_opt(r, Report::unreachable(report::RENDEZVOUS_PORT, hbbs_ok)),
        send_opt(r, Report::unreachable(report::RELAY_PORT, hbbr_ok)),
        send_opt(r, exit.ok().map(|e| Report::watched(e, elapsed))),
    );
}

async fn send_opt(r: &Reporter, report: Option<Report>) {
    if let Some(x) = report {
        r.send(&x).await;
    }
}

async fn spawn_rustdesk(
    peer_id: &str,
    config: Option<&str>,
    _app: AppHandle,
) -> Result<(ConfigOutcome, tokio::process::Child), String> {
    // 0.325.1 (§348): what goes on RustDesk's command line is checked at this,
    // the last boundary, whatever the server said. Each is one argument (no
    // shell), but a value starting with `-` would be read as another option.
    if !valid_peer_id(peer_id) {
        return Err("The server returned a RustDesk ID this launcher will not pass on.".into());
    }
    if let Some(c) = config {
        if !valid_config_arg(c) {
            return Err("The server returned RustDesk settings this launcher will not pass on.".into());
        }
    }
    let binary = find_rustdesk();

    // Point RustDesk at this server before connecting. `--config` rewrites the
    // client's server settings and exits, so it has to complete before
    // `--connect` runs or the connection uses the old rendezvous server.
    //
    // A failure here is deliberately not fatal: a client that is already
    // configured correctly still connects fine, and refusing to launch would
    // turn a cosmetic problem into a broken Connect button.
    let mut outcome = ConfigOutcome::NotSent;
    if let Some(cfg) = config {
        let apply = tokio::process::Command::new(binary)
            .arg("--config")
            .arg(cfg)
            .status();
        // Bounded: this runs on the path a technician is waiting on, and an
        // unbounded await on a third-party binary would turn a hung RustDesk
        // into a Connect button that never does anything at all.
        outcome = match tokio::time::timeout(Duration::from_secs(10), apply).await {
            Ok(Ok(status)) if !status.success() => {
                eprintln!("rustdesk --config exited with {status}; connecting anyway");
                ConfigOutcome::Failed
            }
            Ok(Err(e)) => {
                eprintln!("Could not apply RustDesk server config: {e}; connecting anyway");
                ConfigOutcome::Failed
            }
            Err(_) => {
                eprintln!("rustdesk --config timed out; connecting anyway");
                ConfigOutcome::TimedOut
            }
            Ok(Ok(_)) => ConfigOutcome::Applied,
        };
    }

    let child = tokio::process::Command::new(binary)
        .arg("--connect")
        .arg(peer_id)
        .spawn()
        .map_err(|e| format!("Failed to spawn RustDesk: {e}"))?;

    Ok((outcome, child))
}

/// 0.325.1 (§348): a RustDesk ID as the server's own LAUNCH_PEER_ID_RE has it,
/// `^[A-Za-z0-9][A-Za-z0-9_-]{5,31}$`: never empty, never an option.
pub(crate) fn valid_peer_id(id: &str) -> bool {
    let b = id.as_bytes();
    (6..=32).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

/// 0.325.1 (§348): the `--config` value: printable ASCII with no space, at
/// most 2 KB, and never an option (it starts with a letter).
pub(crate) fn valid_config_arg(cfg: &str) -> bool {
    let b = cfg.as_bytes();
    !b.is_empty()
        && b.len() <= 2048
        && b[0].is_ascii_alphabetic()
        && b.iter().all(|c| c.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::{valid_config_arg, valid_peer_id};

    #[test]
    fn peer_ids_the_server_issues_pass() {
        assert!(valid_peer_id("123456789"));
        assert!(valid_peer_id("1234567890"));
        assert!(valid_peer_id("custom_id-01"));
    }

    #[test]
    fn peer_ids_that_could_be_options_or_junk_are_refused() {
        let long = "1".repeat(33);
        for bad in ["", "-123456789", "--connect", "12345", "123 456789", "12345678\n", "_12345678", long.as_str()] {
            assert!(!valid_peer_id(bad), "{bad:?} should be refused");
        }
    }

    #[test]
    fn config_args_are_one_inert_value() {
        assert!(valid_config_arg("host=rd.example.com,key=abc+/=,api=,relay=rd.example.com,"));
        let long = format!("h{}", "x".repeat(2048));
        for bad in ["", "-c", "--password=x", "host=a b", "host=a\nb", long.as_str()] {
            assert!(!valid_config_arg(bad), "{bad:?} should be refused");
        }
    }
}
