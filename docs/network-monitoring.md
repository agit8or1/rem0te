# Network monitoring

Since 0.270, a customer can have **basic network monitors**: a short, closed
list of checks against the things on its network that are not computers with
an agent — a switch, a printer, a firewall, a line-of-business server, a web
site. The owner's decision of 2026-12-22 sets the scope: "Network monitoring:
basic — ping/TCP/HTTP plus SNMP v2c/v3 probed from an agent or the server,
feeding the existing alerts; m0nitor stays the full product." There is no
topology, no discovery, no SNMP traps, no bandwidth graphs and no syslog
here; those belong to m0nitor.

A failed check is an **ordinary alert**: it appears in **Alerts**, is held by
a maintenance window, notified by the customer's notification levels and
escalated exactly like a disk or service alert. There is no second alerting
system.

## The four checks

| Check | What it does | Up when | Down when |
|---|---|---|---|
| **Ping** | One ICMP echo, `/usr/bin/ping -n -c 1 -W <s> -4\|-6 -- <address>` | a reply arrives | no reply in the timeout |
| **TCP port** | Opens a connection and closes it; sends nothing | the connection opens | refused, no answer, unreachable, or the name does not resolve |
| **HTTP(S)** | One `GET` of a path, the typed name as `Host` and TLS name | the status is in the range (200–399 by default), the keyword is (or is not) in the first 256 KB, and with HTTPS the certificate is valid for more than the days you set | anything else; a redirect is just its status and is never followed |
| **SNMP** | One `GET` of up to eight numeric OIDs, v2c (community) or v3 (USM) | every OID is present and passes its comparison (`present`, `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `contains`) | no answer, an OID missing, a value outside its threshold, or the device refused the community or passphrase |

SNMP v3 offers **HMAC-SHA-1-96 or HMAC-SHA-256-192** authentication and
**AES-128** privacy (authNoPriv or authPriv). MD5 and DES are not offered:
both are broken. noAuthNoPriv is not offered either; use v2c knowingly on a
management network if a device can do nothing better.

Each monitor has an interval (at least a minute on the server, five minutes
on an agent, at most an hour), a timeout (0.5–10 s), how many failures in a
row raise the alert (1–10, three by default) and a severity. **Two good
checks in a row** clear the alert.

### Unknown is never up and never down

A check that **could not be made** is `unknown` and changes nothing: it is
not counted as a failure, does not raise, and does not clear. That is the
case when the server may not send ICMP, when the host resolves to an address
the server may not probe, when an agent did not check in, or when the person
an agent check runs as has lost access to the computer. The console shows the
reason.

## Server or agent

**The server** (the API's network monitor sweep) can run all four checks.
**An agent** can run the TCP check only, through the Windows agent's existing
read-only **TCP port test** diagnostic (`tcp_port`, 0.76): the server stages a
`tcp_port` run on the chosen computer, the heartbeat hands it out like any
diagnostic, the agent connects and closes, and the result comes back as a
diagnostic result. No new agent code and no new execution path. Pick an agent
when the target is on the customer's own network, where the server cannot
(and should not) reach.

An agent check:

- runs **as the person who last saved the monitor**. They must have
  `computers:connect` on that computer when they save it, and the heartbeat
  re-checks it before every run, as for any diagnostic a person asked for: a
  person who loses access stops the check (`not_delivered`, unknown);
- needs a Windows computer of the same customer, bound to its device secret,
  with agent 0.76.0 or later;
- takes a host name or an IPv4 address (the catalog's host rule) and a
  timeout from the catalog's list (1, 2, 3, 5 or 10 seconds);
- is not audited run by run and does not appear in the computer's Diagnostics
  history (the monitor shows it; its newest ten runs are kept). Creating and
  changing the monitor is audited.

ICMP, HTTP and SNMP from an agent are not built. **The owner approved ping
and HTTP from an agent on 2026-12-23**; they need new closed diagnostic keys
in the agent and are not built yet (`mon.network-agent-probes`). **SNMP from
an agent stays forbidden** (§273): it would mean handing a community or v3
passphrases to a device.

## What the server will and will not probe

A server-side check is the shape of an SSRF: the server connects where a
customer's administrator said. So:

- **Never**: link-local addresses (`169.254.0.0/16`, every cloud metadata
  address, and `fe80::/10`), the unspecified, multicast, broadcast, reserved,
  documentation and benchmarking ranges, NAT64, 6to4, Teredo, and the metadata
  names (`metadata.google.internal`, `instance-data` …). A literal is refused
  when the monitor is saved; a name that resolves to one is refused at every
  check.
- **Only on the allowlist**: loopback (`127.0.0.0/8`, `::1`) and private
  ranges (RFC 1918, `100.64.0.0/10`, `fc00::/7`). By default the server probes
  none of them. A **Platform Admin** may allow up to 32 such ranges
  (Settings → Monitoring → Network monitors, or `PUT
  /api/v1/network-monitors/settings`); the list takes nothing but loopback
  and private ranges, every change is audited with before and after, and
  every change asks the Platform Admin to **confirm it is them**
  (`network.allowlist`, on by default since the owner's decision of
  2026-12-23; relaxable under Settings → Confirm it is you like any other). For
  a customer's LAN, an agent check is usually the right answer instead.
- **Public addresses**: allowed.

Every address a name resolves to must pass, and the check connects to the
address that was judged — never the name again — so a DNS answer that changes
between the check and the connection gets nothing.

### ICMP on the production server

The API runs under systemd with `NoNewPrivileges=true` and no capabilities,
so `/usr/bin/ping` cannot use its file capability there, and Ubuntu's default
`net.ipv4.ping_group_range` (`1 0`) allows no unprivileged ICMP socket. **On a
server set up that way, every ping check reports unknown
(`icmp_unavailable`), never down.** The owner approved allowing
it on 2026-12-23 (`mon.network-icmp-host`). It is a host setting, applied
**only at the deploy that ships this release**, by whoever deploys it — not
by the application and not in the build:

**Deploy note (production host, once, as root):**

```bash
GID=$(getent group reboot | cut -d: -f3)
echo "net.ipv4.ping_group_range = $GID $GID" | sudo tee /etc/sysctl.d/60-rem0te-ping.conf
sudo sysctl --system
sysctl net.ipv4.ping_group_range        # must print the reboot group's id twice
```

This lets processes of the `reboot` group (the API's service group) open
unprivileged ICMP echo sockets; the unit keeps `NoNewPrivileges=true` and an
empty capability set. Until it is applied, ping checks stay unknown.

## Secrets

The SNMP community and the v3 passphrases are **write-only**. They are sealed
(AES-256-GCM under `ENCRYPTION_KEY`, purpose
`rem0te-network-monitor-secret-v1`) when saved, opened only immediately
before an SNMP request, and never returned by the API (only `secretSet`),
logged, written to the audit log, put in an alert or a webhook, or synced to
any peer. A change that sends no secrets keeps the stored ones; switching
between v2c and v3 needs new ones.

## Site and dependent computers (0.286)

A monitor can name the **site** its device sits at (one of the customer's
sites) and the **computers that depend on it** — the ones behind that router,
firewall or uplink, up to 200, all active computers of the same customer that
the person saving can see, and at that site when a site is named.

While the monitor's alert is open, the dependents' *Offline* alerts are
grouped under it, the same way a site outage groups a site's: one parent
alert, and nobody is told about each computer while it is open. Each
computer's alert stays its own row with its own evidence and timeline; the
grouping only links it (a *Grouped under an outage* event names the parent and
the monitor). When the monitor's alert resolves, any computer still offline is
told about on its own straight away, and one that stops being a dependent is
released the same way. An alert a network monitor holds is not counted again
towards a site outage. Nothing is checked on the dependent computers because
of this, and a monitor never groups another customer's alerts: the database
refuses a site or a dependent of another customer.

This is grouping, not discovery: rem0te does not map or scan the network to
find dependents. You choose them. Network topology and discovery belong to
ClientSt0r, OPNMGR or an approved collector.

## Who can do what

| What | Who |
|---|---|
| See a customer's network monitors | `monitoring:configure` for the customer, or alert visibility over the whole customer (a Business Owner; a technician whose alert grant is not limited to computers) |
| Add, change, delete, check now | `monitoring:configure` for the whole customer (the monitoring policy rule) |
| Choose an agent | also `computers:connect` on that computer |
| The server allowlist | Platform Admin, after confirming it is them (`network.allowlist`, on by default) |

"Check now" only moves the next check to now; the request itself never
probes anything.

## Limits

50 monitors per customer; 20 agent checks per customer and 5 per computer;
eight OIDs per SNMP monitor. The sweep starts at most 50 server checks a tick
and runs eight at once; each check is claimed with a compare-and-set so a
second API process never runs the same one.

## Settings for tests

- `NETWORK_MONITOR_SWEEP=off` stops the sweep in a process. **A test switch:
  never in production**, where no network monitor would ever be checked again.
- `NETWORK_MONITOR_TICK_SECONDS` (default 15) is how often the sweep looks for
  due checks.

## Evidence

`unit-network-monitors.mjs` (CI) and `e2e-network-monitors.mjs`
(`run-e2e.sh`) prove the rules above against loopback stand-ins only: a TCP
listener, an HTTP server, and an SNMP v2c/v3 responder written independently
of the API's SNMP code. From 0.302 also an HTTPS server on loopback with
certificates from a throwaway test CA that only the suite's scratch API trusts
(`NODE_EXTRA_CA_CERTS` on that process alone): the typed name `localhost`
verified as the TLS name and `Host`, a certificate inside and outside the
expiry window, and a certificate for another name, one from an untrusted CA
and a TLS 1.1-only server each refused as `tls_failed`. That run found a TLS
1.1-only server classed as a generic error (Node reports its protocol_version
alert as `EPROTO`); an HTTPS check now classes it `tls_failed`. **No network monitor has probed a real switch,
printer, firewall or web site**, and no agent check has run on a real Windows
computer; the agent half is the existing `tcp_port` diagnostic, whose
PowerShell has run on GitHub's Windows Server runner (0.76). Readiness stays
none until a lab or production run says otherwise (`mon.network-lab`).
