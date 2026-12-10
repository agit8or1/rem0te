# Security scans

The record of every full scan of this repository: what ran, on what, what each
tool found, and the verdict on every finding. It is for maintainers, and is not
in the in-app docs bundle. The scans that run on every push and pull request are
in [`.github/workflows/security-scans.yml`](../.github/workflows/security-scans.yml)
(invariant §177); this page is where their findings are triaged.

**Secrets are never written here.** A secret-looking finding is named by its
rule, file, line or commit and at most its first four characters.

A clean result means the tool found nothing it looks for. It is not a proof of
security, and nothing below is marked clean that was not scanned.

## What runs where

| Tool | Here (2026-12-10) | CI (`security-scans.yml`) | Blocks CI when |
|---|---|---|---|
| Gitleaks 8.30.1 | Every ref's full history (`--log-opts=--all`) | The pull request's or push's commit range; full history weekly | Any finding but `generic-api-key` |
| TruffleHog 3.100.1 | Every ref's full history, `--no-verification` | Not wired (Gitleaks covers history in CI) | — |
| OSV-Scanner 2.7.1 | Every lockfile (`pnpm-lock.yaml`, `go.sum`) | Same | High or critical with a fixed version |
| `pnpm audit` (pnpm 11.27.0) | `--prod` and full | Not wired (OSV reads the same lockfile) | — |
| Trivy 0.77.0 | `fs`: vuln, secret, misconfig | Same | High or critical vulnerability with a fixed version; high or critical secret |
| Semgrep 1.189.0 | `p/default`, `p/typescript`, `p/nodejs`, `p/golang`, `p/secrets`, `p/github-actions`, `semgrep-rules/nodejs-security.yml`, `--metrics=off` | Same rulesets, digest-pinned image | Never (reports) |
| govulncheck v1.11.0 | Symbol level, `GOOS=linux` and `GOOS=windows`; binary mode on `dist/windows-installer.exe` | Symbol level, both GOOS | A called vulnerability with a fixed version |
| CodeQL (`security-extended`) | **Not run** (cannot run on this host) | JavaScript/TypeScript, Go (linux and windows builds) | Code scanning's own rules |
| OWASP ZAP 2.17.1 | Baseline of the console and an authenticated active scan of the public API, against a disposable stack (`scripts/dast-zap.sh`) | `dast.yml`, weekly and on demand | A High alert fails the job |
| `systemd-analyze security --offline` | Every unit in `deploy/systemd/` and the release timestamp-refresh unit | Not wired | — |
| `caddy validate` (Caddy 2.11.9) | `deploy/caddy/Caddyfile` | Not wired | — |

Why the gate is drawn there: a secret in a commit cannot be taken back by a
later commit, so it must stop the merge; a high or critical vulnerability with
a fix available is fixable now. A finding with no fixed version, or of medium
severity or lower, is reported to code scanning instead, so that one upstream
advisory with no fix cannot block every merge while it waits.
`generic-api-key` is reported but does not block because it matches any long
random-looking string (fixture ids, hashes, test keys); every one of its 162
historical matches was a false positive. An unreadable report blocks.

## Not scanned

- **The launcher's Rust dependencies.** `apps/launcher/src-tauri` has no
  committed `Cargo.lock`, so no tool can resolve their versions
  (`sec.launcher-cargo-lock`).
- **CodeQL** has not run anywhere yet (`sec.codeql-first-triage`).
- **The Caddyfile and the systemd units** have no scanner in Trivy's set; they
  were checked by `caddy validate` and `systemd-analyze security` instead.
- **The production host itself.** Nothing here scanned `/opt/reboot-remote` or
  a live server; Admin → Security (§84) reads the host.

## 2026-12-10 — the full scan (0.187)

Tree: 415d8ca2 (v0.175.0) plus this release's changes; history: every ref, 629
commits (630 on the re-run).

| Date | Tool | Version | Finding | Severity | File | Verdict | Evidence |
|---|---|---|---|---|---|---|---|
| 2026-12-10 | Gitleaks | 8.30.1 | `jwt` ×61, `generic-api-key` ×17 | high | `docs/contracts/ticket-rmm-v1/examples/**/*.json` | false positive | Contract examples signed with the committed `*.TEST-ONLY.pem` keys, never used by any server. Allowlisted by path for `jwt` and `generic-api-key` in `.gitleaks.toml`. |
| 2026-12-10 | Gitleaks | 8.30.1 | `private-key` ×3 | high | `docs/contracts/ticket-rmm-v1/examples/keys/*.TEST-ONLY.pem` | false positive | Test-only contract keys, named so; allowlisted by that path pattern only. |
| 2026-12-10 | Gitleaks | 8.30.1 | `private-key` ×1 | high | `apps/api/scripts/unit-warranty-vendors.mjs` | false positive | A throwaway EC key the unit test builds against the Apple stand-in. Allowlisted by path for `private-key`. |
| 2026-12-10 | Gitleaks | 8.30.1 | `stripe-access-token` ×1 (`rk_l…`) | high | `apps/api/scripts/unit-ai-timeline.mjs` | false positive | A made-up token the redaction test proves is removed before text reaches an AI provider. Allowlisted by path for that rule. |
| 2026-12-10 | Gitleaks | 8.30.1 | `generic-api-key` ×62 | medium | `tools/windows-installer/internal/msa/testdata/msa-grants.json` | false positive | The shared grant fixture, generated with test-only keys by `gen-msa-grant-fixture.mjs`. Allowlisted by path. |
| 2026-12-10 | Gitleaks | 8.30.1 | `generic-api-key` ×45 | medium | unit/e2e scripts, Go tests, `gen-r3-examples.mjs`, `capture-wire.mjs`, `screenshots.mjs` | false positive | Fixture values in tests and capture tooling; allowlisted by each file's own path in `.gitleaks.toml`, or by the placeholder shape below. |
| 2026-12-10 | Gitleaks | 8.30.1 | `generic-api-key` ×37 | medium | `CHANGELOG.md`, `docs/setup.md`, `docs-content.generated.ts`, `check-security-invariants.mjs`, `warranty.service.ts`, `mdm-setup.service.ts`, `removal-kinds.json` | false positive | Secret-box purpose labels (`rem0…`, e.g. `rem0te-…-v1`) and `0123…` placeholders. Allowlisted by those two exact value shapes, not by path. |
| 2026-12-10 | Gitleaks | 8.30.1 | `generic-api-key` ×1 (`LJ9s…`), commit 560ffcd2 | medium | `apps/api/__APPDATA__/RustDesk/config/RustDesk2.toml` (history only) | false positive; no rotation | The RustDesk relay server's **public** key, which every client is given. The file was removed in 94b6427e and no password was in it. Allowlisted by that path for history. |
| 2026-12-10 | Gitleaks (re-run with `.gitleaks.toml`) | 8.30.1 | none | — | every ref | clean | 630 commits, "no leaks found". |
| 2026-12-10 | TruffleHog | 3.100.1 | `JWT` ×61, unverified | — | contract examples | false positive | The same TEST-ONLY examples as Gitleaks' `jwt`. 0 verified. |
| 2026-12-10 | TruffleHog | 3.100.1 | `URI` ×1 (`bob:…`), unverified | — | `apps/api/scripts/unit-ai-timeline.mjs:38` | false positive | A made-up `https://user:pass@files.example.com` the redaction test removes. |
| 2026-12-10 | OSV-Scanner | 2.7.1 | none | — | `pnpm-lock.yaml` (978 packages), `tools/windows-installer/go.sum` (17) | clean | |
| 2026-12-10 | pnpm audit | 11.27.0 | none | — | `--prod` and full | clean | 0 advisories at any severity. |
| 2026-12-10 | govulncheck | v1.11.0 | none | — | `tools/windows-installer`, `GOOS=linux` and `GOOS=windows` | clean | go1.27.5, vulnerability database of 2026-12-04, symbol level. |
| 2026-12-10 | govulncheck (binary) | v1.11.0 | GO-2026-6859 / CVE-2026-97054 | high | `dist/windows-installer.exe` (tracked, go1.26.10) | **needs owner** | net/http's MaxBytesReader header race, fixed in go1.26.11. The legacy bootstrap stub is served by `public.controller.ts` only when no signed agent target is published, and is an HTTP client, so the server-side path is unlikely to be reachable. Rebuilding it is a production artifact change to verify on Windows: `sec.legacy-installer-stub-go`. |
| 2026-12-10 | Trivy (vuln) | 0.77.0 | none | — | repository | clean | |
| 2026-12-10 | Trivy (secret) | 0.77.0 | `gcp-service-account` | critical | `apps/web/app/(app)/settings/mobile-devices/page.tsx:431` | false positive | Help text listing the fields of a service-account file; no key. `.trivyignore.yaml` names the rule and the path, expiring 2027-06-10. |
| 2026-12-10 | Trivy (misconfig) | 0.77.0 | DS-0002 (high), DS-0013 ×2 (medium), DS-0026 (low) | high | `.oss-scanner/Dockerfile` | accepted | The OSS scanner's build environment: runs as root, `WORKDIR` and no `HEALTHCHECK`. Never built or deployed by this project. Suppressed by id and path, expiring 2027-06-10. |
| 2026-12-10 | Trivy (re-run with `.trivyignore.yaml`) | 0.77.0 | none | — | repository | clean | |
| 2026-12-10 | Semgrep | 1.189.0 | `gcm-no-tag-length` ×6 | error | `secret-box.ts`, `email.service.ts`, `sso.service.ts`, `enrollment.service.ts`, `endpoints.service.ts`, `mfa.service.ts` | **fixed** | AES-GCM decryption took the tag length from the stored value (Node accepts 4 bytes). Every site now passes `authTagLength: 16`; `unit-security-scans.mjs` refuses a 4-byte tag and holds the sites. The two e2e helpers got the same option. |
| 2026-12-10 | Semgrep | 1.189.0 | `contains-bidirectional-characters` ×12 | warning | `saved-filters.ts`, `policies.ts`, `remediation-request.ts` | **fixed** | Literal bidi override characters inside refusal patterns, there to be refused; now `\u` escapes, matching the same characters. |
| 2026-12-10 | Semgrep | 1.189.0 | `dependabot-missing-cooldown` ×4 | medium | `.github/dependabot.yml` | **fixed** | `cooldown: default-days: 7` on every ecosystem (security updates are not delayed). |
| 2026-12-10 | Semgrep | 1.189.0 | `dangerous-exec-command` ×18 | error | `tools/windows-installer/**` | false positive | Each site runs an absolute or fixed program with an argument array and no shell, and is held by its own invariant section (§14, §39, §40, §59, §61, §64, §80, §82, §87). Inline `nosemgrep` with the reason. |
| 2026-12-10 | Semgrep | 1.189.0 | `missing-unlock-before-return` ×2 | error | `internal/tray/limit.go` | false positive | The `return` is inside a closure; the mutex is released after it. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `detect-child-process` ×3 | error | `admin.service.ts`, `update.service.ts` | false positive | `df`, `systemctl`, the fixed sudo wrappers and `/usr/bin/hbbs --version`, argument arrays, `shell: false`. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `bypass-tls-verification` ×2, `no-disable-tls-validation` ×2 | error | `admin/host-security/host-runner.ts` | false positive | Admin → Security reads this host's own certificate over loopback to report on it (`authorized` is reported, not trusted), and probes its own headers; no credential is sent. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `regex-dos` ×13, `detect-non-literal-regexp` ×6 | warning | `host-runner.ts`, `parsers.ts`, `redact.ts`, `text.ts`, `catalog.ts`, `mail-content.ts`, `pki.ts`, `windows-script.ts`, `static-checks.ts`, `docs-browser.tsx`, `diagnostic-params.ts` | false positive | Patterns built from constants, from escaped input, or bounded label patterns on length-capped input. Inline `nosemgrep` with the reason at each. |
| 2026-12-10 | Semgrep | 1.189.0 | `path-join-resolve-traversal` ×4, `express-res-sendfile` ×2 | warning | `update-trust.service.ts`, `update-trust.controller.ts`, `rustdesk.service.ts` | false positive | The update repository's paths pass a strict charset and a realpath containment check before `sendFile`; the RustDesk version passed `^\d+\.\d+\.\d+$`. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `raw-html-format` ×1 | warning | `approval-signer/page.ts` | false positive | Every value goes through `esc()`. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `detected-google-gcm-service-account` ×2 | error | `mdm/setup/pki.ts`, the mobile devices page | false positive | One builds the sealed JSON from the uploaded key; the other is help text. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `curl-pipe-bash` ×1 | warning | `deploy/scripts/install.sh:69` | accepted | NodeSource's installer over HTTPS, run once by the operator at install, as NodeSource documents. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `detect-insecure-websocket` ×1, `dynamic-urllib-use-detected` ×1 | warning | `deploy/scripts/hbbs-probe.py`, `rem0te-external-check.py` | false positive | Operator diagnostics: an unencrypted WebSocket only with `--no-tls` against the local port; a URL built from this host's own name, https with verification. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `pnpm-trust-policy`, `pnpm-block-exotic-sub-dependencies`, `pnpm-minimum-release-age` | medium | `pnpm-workspace.yaml` | **needs owner** | The workspace relies on pnpm 11's defaults. Setting these can refuse installs: `sec.pnpm-install-policy`. |
| 2026-12-10 | Semgrep | 1.189.0 | 239 findings (`regex-dos`, `no-new-function`, `detected-jwt-token`, `detected-google-oauth-access-token`, `unknown-value-with-script-tag`, `hardcoded-*`, …) | mixed | unit and e2e suites, `apps/web/scripts/`, `test-pki.mjs`, the contract's examples | false positive | Tests and capture tooling that never ship: made-up secrets, bidi and control characters fed to refusal paths, patterns from their own constants, `new Function` over the page under test. Ignored by path in `.semgrepignore`. |
| 2026-12-10 | Semgrep | 1.189.0 | 13 findings | warning | `build-signed-installer.mjs`, `check-design-tokens.mjs`, `check-versions.mjs`, `compat-wire.mjs`, `compat/capture-wire.mjs`, `compat-agents.sh`, `gen-api-reference.mjs` | false positive | Repository tooling over its own inputs; each file and reason listed in `.semgrepignore`. |
| 2026-12-10 | Semgrep | 1.189.0 | Go `*_test.go` files | — | `tools/windows-installer/**` | not scanned by the first run; false positive on the re-run | The first run used Semgrep's built-in ignore list, which skips `*_test.go`. `.semgrepignore` replaces that list, so the re-run read them: 18 `dangerous-exec-command`, one `math-random-used` and one `string-to-int-signedness-cast`, all in unit and Windows lab tests that start processes on purpose. Ignored by `*_test.go` in `.semgrepignore`. |
| 2026-12-10 | Semgrep | 1.189.0 | 7 parse errors | — | `lab-windows.yml` ×4, `lab-screen-reader.yml` ×2, `unit-backup-setup.mjs` | not scanned | Semgrep's internal matching errors on two workflows and a syntax it does not parse; those files were not covered by Semgrep (Gitleaks, Trivy and §177's audit still read them). |
| 2026-12-10 | Semgrep (re-run with `.semgrepignore` and `nosemgrep`) | 1.189.0 | 3: the pnpm install-policy findings | — | repository | needs owner (the 3 above); nothing else | |
| 2026-12-10 | ZAP | 2.17.1 | 10055 CSP: `script-src 'unsafe-inline'`, `style-src 'unsafe-inline'`, wildcard `img-src https:` | medium | the console (every page) | accepted | The App Router inlines its hydration payload; `next.config.js` records why. A nonce-based policy is `sec.csp-nonce`. |
| 2026-12-10 | ZAP | 2.17.1 | 10021 X-Content-Type-Options missing ×5 | low | `/_next/static/**` | false positive | The DAST stack serves the standalone build directly; in production Caddy adds `nosniff` to every response (`deploy/caddy/Caddyfile`). |
| 2026-12-10 | ZAP | 2.17.1 | 10019 Content-Type missing (1–3 per run), 10109 Modern Web Application, 10104 User Agent Fuzzer | informational | `/`, `/robots.txt`, `/sitemap.xml`; the public API | false positive | Bodyless redirects; a single-page app; the fuzzer's differing answers are the API's own 401/404s. |
| 2026-12-10 | ZAP (API active scan) | 2.17.1 | no alert above informational | — | 26 public API routes from `openapi.json`, authenticated with a 12-scope fixture key | clean | Two runs. The second run checked first that the key opens the API (200, 401 without). 15-minute cap; about 2 minutes used. |
| 2026-12-10 | systemd-analyze | 255 | `reboot-remote-web` exposure 5.8 | medium | `deploy/systemd/reboot-remote-web.service` | **needs owner** | The API unit scores 4.5 with `SystemCallFilter=@system-service`; the web unit has none: `sec.web-unit-syscall-filter`. API 4.5, worker 2.7, signer 1.3, release timestamp refresh 3.2 (placeholders substituted): OK. |
| 2026-12-10 | caddy validate | 2.11.9 | none | — | `deploy/caddy/Caddyfile` | clean | Adapts; HSTS, nosniff, `X-Frame-Options DENY`, Referrer-Policy, Permissions-Policy, `-Server` present. |

### Secrets in history

None needs rotating. The one non-test value in history is the RustDesk relay's
public key (`LJ9s…`, `generic-api-key`, commit 560ffcd2,
`apps/api/__APPDATA__/RustDesk/config/RustDesk2.toml`, removed in 94b6427e): it
is published to every client by design. Every other match is a test fixture, a
TEST-ONLY contract key, a purpose label or a placeholder. History was not
rewritten.

## Suppressions

Each is narrow: a path, or an exact value shape, for a named rule. None turns
off a rule everywhere.

- **`.gitleaks.toml`** extends the default rules. Its allowlists: two value
  shapes (`rem0te-…` labels, `0123…` placeholders); the contract's examples
  and TEST-ONLY keys by path; each test fixture file by its own path for
  `generic-api-key` (and one each for `private-key` and
  `stripe-access-token`); the removed RustDesk config for history.
- **`.trivyignore.yaml`**: one secret rule on one page, three Dockerfile checks
  on `.oss-scanner/Dockerfile`; each with a statement and an expiry.
- **`.semgrepignore`**: tests, capture tooling, the contract's examples and
  seven tooling scripts, each with its reason. Shipped code has none; its
  false positives are inline `nosemgrep: <rule> -- <reason> (0.187)`.

When a suppression's expiry passes, the finding returns and is triaged again.
