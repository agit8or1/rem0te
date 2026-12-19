# ClientSt0r handoff (UI/UX)

Rem0te's record of the shared design work with ClientSt0r (directive §32).
ClientSt0r is the reference implementation of the shared design system;
Rem0te follows it and proposes changes through this page and
[`INTEGRATION_COORDINATION.md`](../../INTEGRATION_COORDINATION.md). Rem0te never
changes ClientSt0r's repository.

## 1. Adopted specification

| | |
|---|---|
| Shared specification | Published: `docs/ux/SHARED_DESIGN_SYSTEM.md` and `design-tokens.json` in ClientSt0r's repository (shipped in its v3.17.779) |
| Adopted commit | ClientSt0r `main` at **`1fceee6de5bf5c10d44917e0cf7c075730461566`** (2026-12-09, ClientSt0r v3.17.888), read-only |
| Adopted versions | Design specification **1.0.0**; cross-application UX contract **0.1.0 (draft)**; handoff (`REM0TE_HANDOFF.md`) **1.0.0-draft** |
| What is adopted | The terminology (contract §2), one health badge per connection (§7.2, CX-4), *Offline* for an unreachable peer (CX-5), "Status unknown" and "as of" for stale data (§8), and the existing device deep link (§5.1). Not adopted: the general deep-link form and discovery keys (CX-1 to CX-3, proposals), the application switcher (§3, which needs CX-1) |
| Rem0te tokens | [design-tokens.json](design-tokens.json), draft 0; the values the console ships are in [UI_DESIGN_SYSTEM.md](../UI_DESIGN_SYSTEM.md). Comparing them with the published 1.0.0 tokens value by value is `ux.shared-tokens-diff` (planned) |
| Rem0te version | 0.173.0 |
| Before 0.173 | Checked against `main` at `2d26c30920c5ca12a12893c46ac5ada31fe26a06` (2026-11-25), when `docs/ux` answered 404, and nothing was adopted |

The specification is a development-time reference. Nothing is loaded from
ClientSt0r at runtime, and a different specification version on either side
never affects interoperability (contract §11).

## 2. Compatibility matrix

| Rem0te | Design specification | Integration protocol | ClientSt0r tested against |
|---|---|---|---|
| 0.85.1 | none adopted (planning tokens draft 0) | `ticket-rmm-v1` revision 2; revisions 3–6 proposed (see `INTEGRATION_COORDINATION.md` §5–§5C) | none in this batch; path A code-level only (2026-11-11) |
| 0.173.0 | spec 1.0.0, UX contract 0.1.0 draft, at `1fceee6d` (terminology, health words, stale wording, device deep link) | `ticket-rmm-v1` revision 3; revisions 4–8 proposed (`INTEGRATION_COORDINATION.md` §12) | none: verified against the reference peer only (`cs.contract-live-peer`) |

## 3. Implemented design components

None yet. Inventory and targets: [COMPONENT_INVENTORY.md](COMPONENT_INVENTORY.md),
[SHARED_DESIGN_SYSTEM.md](SHARED_DESIGN_SYSTEM.md) §4.

## 4. Shared navigation compliance

| Directive §6 item | Rem0te 0.85.1 |
|---|---|
| Application identity | Yes (branding name, logo, accent) |
| Optional application switcher | No switcher (correct while nothing is paired) |
| Customer selector | A business switcher for an MSP technician with live assignments; a Platform Admin has no customer context selector (pages take a business filter instead) |
| Global search, Ctrl+K | Yes (devices, businesses, sites, people, open alerts) |
| Favourites, recent records | "Your recent devices" on the dashboard only; no favourites |
| Notifications | Chat inbox and task toasts; no general notification centre |
| Pending approvals | A dashboard tile, and from 0.112 a header indicator (only when something waits; links, never an Approve button) |
| Help and documentation | Yes (sidebar, `/docs`, `/help`) |
| User profile | Yes (My Account) |
| Theme selection | Light/dark toggle; *System* is stored but cannot be chosen again once toggled |
| Density | Device list only |
| Collapsible sidebar, icon rail, flyouts, nav search | Drawer below `md`; no rail, no collapse, no nav search |
| Logical groups | Dashboard, Devices, Alerts, Automation, Patching, Backups, Remote Support, Reports, Settings. Customers (Businesses) sits inside Settings |
| Breadcrumbs | None |

### Alignment at 0.173 (spec 1.0.0, contract 0.1.0 draft)

| Shared rule | Rem0te 0.173 |
|---|---|
| Terminology: *Customer* | The menu, the pages and the customer selector say *Customer*; 0.173 changed the last labels that said *Business* (mobile device setup) and *Every customer* (the Backups filter says *All customers*, as the selector does). The role names *Business Owner* and *Business User* are kept ([UI_DESIGN_SYSTEM.md](../UI_DESIGN_SYSTEM.md#words)) |
| Terminology: *Device* | Yes since 0.87.1 |
| Terminology: *Ticket integration pairing* | *Administration → Integrations* calls the card *Ticket integration pairings* (was *Paired applications*) |
| Health: one badge per connection (CX-4) | Yes (0.173): Connected, Degraded, Offline, Action needed, Security Blocked; *Status unknown* when the last answer is over ten minutes old or has no time, with "as of {time}" or "not checked yet" |
| *Offline*, never *Disconnected* (CX-5) | Yes: no technician-facing text says *Disconnected* for a peer |
| Stale data says "as of" | The health badge, and every ticket link (when observed, and now) |
| Device deep link `{site root}/endpoints/{id}` (§5.1) | Works; listed with the other addresses other applications use in [NAVIGATION_MIGRATION.md](../NAVIGATION_MIGRATION.md#deep-links-other-applications-use-0173), checked by `unit-nav-model.mjs` |
| General deep links, context parameters (CX-1, CX-2) | Not built: proposals. Rem0te reads no `ctx_*` parameter |
| Application switcher (§3) | Not built: it needs CX-1 and a paired peer's console address |
| Navigation sections | Rem0te keeps its own nine groups; the contract leaves an application's sections to it |
| Product name spelling | Rem0te writes *ClientSt0r*, as its own documents and the contract's schemas do; ClientSt0r's documents write *Clientst0r*. Unchanged |

## 5. Standalone requirements compliance

See [STANDALONE_REQUIREMENTS.md](STANDALONE_REQUIREMENTS.md#status-at-0851-updated-for-0102).

## 6. Proposed shared design improvements (for ClientSt0r to consider)

1. **Text variants of the status colours.** Four of the directive's colours
   (accent, information, healthy, warning) are under 4.5:1 as text on white.
   Rem0te's draft adds a `text-light` / `text-dark` variant per status
   ([SHARED_DESIGN_SYSTEM.md §2](SHARED_DESIGN_SYSTEM.md#contrast)). Proposed for
   the shared tokens.
2. **Filled buttons.** White on #16A34A (3.3:1) and on a lighter dark-mode blue
   (#3B82F6, 3.7:1) fail. Proposed: success buttons #15803D; primary buttons
   #2563EB in both themes.
3. **An `unknown` status tone** (slate) distinct from healthy, used for
   unknown, stale, unsupported and unavailable, each with its own word.
4. **12 px minimum text** in the shared type scale.

## 7. Supported integration capabilities (unchanged by this work)

Path A (device sync over the public API) and path B (`ticket-rmm-v1`
revision 2) as recorded in `INTEGRATION_COORDINATION.md` §3–§4. No protocol
change is made by the UX initiative's first batch.

## 8. Proposed protocol changes

Drafted in [CROSS_APP_UX_CONTRACT.md](CROSS_APP_UX_CONTRACT.md) §3.2 and §4, not
yet filed in `INTEGRATION_COORDINATION.md` and not implemented:

- `peers[].consoleUrl` in Rem0te's root-controlled peers file;
- deep-link templates (`ticket`, `customer`, `asset`) in ClientSt0r's
  `/capabilities`, so Rem0te shows *Open in ClientSt0r* only where ClientSt0r
  says it works.

They will be filed as their own revision proposal before any code, and wait for
ClientSt0r's acknowledgement.

## 9. Compatibility requirements and security constraints

- No shared cookies, sessions, databases or security domains. No token or
  credential in a URL. No runtime asset from the other application's server.
- A switch or link never authorizes anything; Rem0te re-checks every request.
- Links out use only root-configured base URLs and capability-listed paths;
  no open redirect.
- ClientSt0r never approves privileged execution on a Rem0te computer.

## 10. Known limitations

- No running ClientSt0r instance has been used for any UX check, and no
  contract test has run against a real ClientSt0r (`cs.contract-live-peer`).
- The published 1.0.0 tokens have not been compared with Rem0te's value by
  value (`ux.shared-tokens-diff`).
- The terminology pass shipped in 0.87.1; 0.173 finished the last labels.
  The role names *Business Owner* and *Business User* stay.

## 11. Reference screenshots

The baseline audit's screenshots (every major page, light and dark, at 390,
1280 and 1920 px) were taken on an isolated demo stack and kept outside the
repository. The published gallery is [`docs/screenshots.md`](../screenshots.md);
it predates this audit and is listed as stale in
[UX_AUDIT.md](UX_AUDIT.md#documentation-and-screenshots).

## 12. Test results

UX audit results and baselines: [UX_AUDIT.md](UX_AUDIT.md),
[WORKFLOW_BENCHMARKS.md](WORKFLOW_BENCHMARKS.md). 0.173: the contract's five
properties against the reference peer (`INTEGRATION_COORDINATION.md` §8), and
the wording and deep links in `unit-integrations-overview.mjs` and
`unit-nav-model.mjs`. No cross-application test with a real ClientSt0r.

## 13. Dependencies on ClientSt0r

| Needed | For | Blocking? |
|---|---|---|
| The published `docs/ux` specification and tokens | P0-2 token layer final values | No: published (1.0.0) and adopted for wording at `1fceee6d`; the value-by-value comparison is `ux.shared-tokens-diff` |
| Acknowledgement of the deep-link / `consoleUrl` proposal | P0-4 switcher, *Open in ClientSt0r* | Yes, for those two only |
| Revisions 3–6 already proposed | Ticket workflows (directive §17) | Yes, for the paired workflows only |
