//! What the launcher tells Rem0te about one Connect (0.200, §195).
//!
//! Redeeming a link hands the launcher a report credential for that link's
//! one support session: five minutes, accepted only by
//! `POST /api/v1/launcher/report`, and only for stage reports. The launcher
//! reports what it can see on the technician's computer and nothing else:
//!
//! - RustDesk started (`client_opened`), with what `rustdesk --config` did
//!   first, or could not be started (`client_launch_failed`,
//!   `client_start_failed`);
//! - what became of that process in the few seconds it watches it
//!   (`client_process_observed`: still running, or exited with its code);
//! - whether this server's hbbs (TCP 21116) and hbbr (TCP 21117) answer a TCP
//!   connect from here, reported only when one does not
//!   (`transport_reported`, `rendezvous_unreachable` / `relay_unreachable`).
//!
//! It never reports a connection, consent or an end: RustDesk does not tell
//! the program that started it any of those, so the launcher cannot know.
//! Every report is bounded and best-effort: a technician waiting on Connect
//! never waits on bookkeeping, and a failed report changes nothing locally.

use serde::Serialize;
use std::time::Duration;

/// How long the launcher watches the RustDesk process it started.
pub const WATCH: Duration = Duration::from_secs(4);
/// One TCP connect to hbbs or hbbr, as long as the Connect script allows.
pub const PROBE: Duration = Duration::from_secs(2);
/// One report to the server.
pub const SEND: Duration = Duration::from_secs(5);

pub const RENDEZVOUS_PORT: u16 = 21116;
pub const RELAY_PORT: u16 = 21117;

/// What `rustdesk --config` did before the launch (the server's closed list).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigOutcome {
    Applied,
    Failed,
    TimedOut,
    NotSent,
}

/// One report, exactly as the server's DTO takes it. Fields a report does not
/// carry are left out, because the server refuses a field that does not
/// belong to the event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Report {
    ClientOpened {
        config: ConfigOutcome,
    },
    ClientLaunchFailed {
        reason: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    TransportReported {
        reason: &'static str,
    },
    ClientProcessObserved {
        process: &'static str,
        #[serde(rename = "exitCode", skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(rename = "observedMs")]
        observed_ms: u32,
    },
}

impl Report {
    /// RustDesk could not be started. The OS's words, reduced to printable
    /// ASCII and 200 characters, as the server keeps them.
    pub fn start_failed(err: &str) -> Report {
        let detail: String = err.chars().filter(|c| (' '..='~').contains(c)).take(200).collect();
        Report::ClientLaunchFailed {
            reason: "client_start_failed",
            detail: if detail.is_empty() { None } else { Some(detail) },
        }
    }

    /// What the watch saw: `None` is still running when it ended; `Some(code)`
    /// exited, with the OS's code when there was one (a Unix signal has none).
    pub fn watched(exit: Option<Option<i32>>, observed: Duration) -> Report {
        let observed_ms = observed.as_millis().min(60_000) as u32;
        match exit {
            None => Report::ClientProcessObserved { process: "running", exit_code: None, observed_ms },
            Some(code) => Report::ClientProcessObserved { process: "exited", exit_code: code, observed_ms },
        }
    }

    /// A probe that got no answer, or nothing for one that did.
    pub fn unreachable(port: u16, answered: bool) -> Option<Report> {
        if answered {
            return None;
        }
        match port {
            RENDEZVOUS_PORT => Some(Report::TransportReported { reason: "rendezvous_unreachable" }),
            RELAY_PORT => Some(Report::TransportReported { reason: "relay_unreachable" }),
            _ => None,
        }
    }
}

/// The relay host the server named, if it is a plain hostname or address.
/// It came from the launcher's own server, never from the link; this is a
/// second look, the same characters the server allows (`HOSTNAME_RE`).
pub fn probe_host(host: Option<&str>) -> Option<&str> {
    let h = host?;
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-');
    if ok {
        Some(h)
    } else {
        None
    }
}

/// The report credential, if the server sent one that looks like one: 64
/// lower-case hex characters. Anything else is not used.
pub fn report_token(raw: Option<&str>) -> Option<&str> {
    let t = raw?;
    if t.len() == 64 && t.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
        Some(t)
    } else {
        None
    }
}

/// Does `host:port` answer a TCP connect within `PROBE`? Name resolution
/// counts against the same bound; failing to resolve is not answering.
pub async fn probe(host: &str, port: u16) -> bool {
    matches!(
        tokio::time::timeout(PROBE, tokio::net::TcpStream::connect((host, port))).await,
        Ok(Ok(_))
    )
}

/// Sends reports for one session to the launcher's own server.
pub struct Reporter {
    client: reqwest::Client,
    url: String,
    token: String,
}

impl Reporter {
    /// `api_base` is the launcher's configured server (`allowed_api_base`),
    /// never an address from the link.
    pub fn new(api_base: &str, token: &str) -> Option<Reporter> {
        let client = reqwest::Client::builder().timeout(SEND).build().ok()?;
        Some(Reporter {
            client,
            url: format!("{}/api/v1/launcher/report", api_base.trim_end_matches('/')),
            token: token.to_string(),
        })
    }

    /// Best-effort, bounded by `SEND`; the answer is not read.
    pub async fn send(&self, report: &Report) {
        let _ = self
            .client
            .post(&self.url)
            .bearer_auth(&self.token)
            .json(report)
            .send()
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reports_serialise_as_the_server_takes_them() {
        let j = |r: &Report| serde_json::to_value(r).unwrap();
        assert_eq!(j(&Report::ClientOpened { config: ConfigOutcome::TimedOut }), json!({ "event": "client_opened", "config": "timed_out" }));
        assert_eq!(
            j(&Report::start_failed("program not found")),
            json!({ "event": "client_launch_failed", "reason": "client_start_failed", "detail": "program not found" })
        );
        assert_eq!(
            j(&Report::watched(None, Duration::from_millis(4000))),
            json!({ "event": "client_process_observed", "process": "running", "observedMs": 4000 })
        );
        assert_eq!(
            j(&Report::watched(Some(Some(1)), Duration::from_millis(900))),
            json!({ "event": "client_process_observed", "process": "exited", "exitCode": 1, "observedMs": 900 })
        );
        assert_eq!(
            j(&Report::watched(Some(None), Duration::from_millis(900))),
            json!({ "event": "client_process_observed", "process": "exited", "observedMs": 900 })
        );
        assert_eq!(
            j(&Report::unreachable(RELAY_PORT, false).unwrap()),
            json!({ "event": "transport_reported", "reason": "relay_unreachable" })
        );
    }

    #[test]
    fn only_listed_reasons_and_only_failures_are_reported() {
        assert_eq!(Report::unreachable(RENDEZVOUS_PORT, true), None);
        assert_eq!(Report::unreachable(80, false), None);
        assert_eq!(
            Report::unreachable(RENDEZVOUS_PORT, false),
            Some(Report::TransportReported { reason: "rendezvous_unreachable" })
        );
    }

    #[test]
    fn start_failure_detail_is_printable_and_bounded() {
        match Report::start_failed(&format!("bad\u{7}\n{}", "x".repeat(400))) {
            Report::ClientLaunchFailed { reason, detail: Some(d) } => {
                assert_eq!(reason, "client_start_failed");
                assert!(d.starts_with("bad") && d.len() == 200 && d.chars().all(|c| (' '..='~').contains(&c)));
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(Report::start_failed("\n"), Report::ClientLaunchFailed { reason: "client_start_failed", detail: None });
    }

    #[test]
    fn watch_time_is_capped_at_a_minute() {
        match Report::watched(None, Duration::from_secs(3600)) {
            Report::ClientProcessObserved { observed_ms, .. } => assert_eq!(observed_ms, 60_000),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn probe_host_and_token_are_checked() {
        assert_eq!(probe_host(Some("relay.example.com")), Some("relay.example.com"));
        assert_eq!(probe_host(Some("10.0.0.5")), Some("10.0.0.5"));
        assert_eq!(probe_host(Some("evil.example.com:80")), None);
        assert_eq!(probe_host(Some("a b")), None);
        assert_eq!(probe_host(Some("")), None);
        assert_eq!(probe_host(None), None);
        let t = "0123456789abcdef".repeat(4);
        assert_eq!(report_token(Some(t.as_str())), Some(t.as_str()));
        let upper = t.to_uppercase();
        assert_eq!(report_token(Some(upper.as_str())), None);
        assert_eq!(report_token(Some(&t[..48])), None);
        assert_eq!(report_token(None), None);
    }
}
