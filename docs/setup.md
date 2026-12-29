# Rem0te — Setup Guide

This guide covers everything you need to go from a blank Ubuntu server to a fully running Rem0te instance.

---

## Requirements

| | Minimum | Recommended |
|---|---|---|
| **OS** | Ubuntu 22.04 / Debian 12 | Ubuntu 22.04 LTS |
| **RAM** | 1 GB | 2 GB |
| **CPU** | 1 vCPU | 2 vCPU |
| **Disk** | 10 GB | 20 GB |
| **Network** | Public IP | Domain name with DNS A record |

**Ports that must be open (firewall/security group):**

| Port | Protocol | Purpose |
|------|----------|---------|
| 80 | TCP | HTTP / Let's Encrypt challenge |
| 443 | TCP | HTTPS |
| 21115 | TCP | RustDesk NAT test |
| 21116 | TCP + UDP | RustDesk ID server (hbbs) |
| 21117 | TCP | RustDesk relay (hbbr) |
| 21118–21119 | TCP | RustDesk websocket (optional) |

These minimums are for a small fleet. For CPU, memory, disk and PostgreSQL by number of devices (50, 250, 1,000,
5,000), with the measured cost of a heartbeat and how fast the database grows, see
[server-sizing.md](server-sizing.md).

> **Domain vs IP address:** Using a domain name is strongly recommended — you get automatic HTTPS via Let's Encrypt. Bare IP addresses work but use plain HTTP.

---

## Automated Installation (recommended)

The install script sets up everything in one shot: Node.js, PostgreSQL, RustDesk server, Caddy reverse proxy, fail2ban, systemd services, and Rem0te itself.

```bash
# 1. Clone the repo
git clone https://github.com/agit8or1/rem0te
cd rem0te

# 2. Run the installer
sudo bash deploy/scripts/install.sh your-domain.example.com admin@example.com
```

Replace `your-domain.example.com` with your actual domain (DNS must already point to this server). The email is for your platform admin account — if omitted it defaults to `admin@your-domain`.

**The installer will:**
- Install Node.js 22, pnpm, PostgreSQL, Caddy, fail2ban, ufw
- Download and install RustDesk server (`hbbs` + `hbbr`) and generate its keypair
- Generate random secrets (JWT, encryption key, DB password)
- Build the app from source
- Configure Caddy with automatic HTTPS (the bare server IP redirects to the domain rather than serving plain HTTP)
- Turn on the firewall: inbound SSH, 80, 443 and RustDesk's 21115–21119 only
- Install two root-owned sudo wrappers, `/usr/local/sbin/rem0te-f2b` and `/usr/local/sbin/rem0te-rustdesk-server-upgrade`, which are the only privileged commands the API may run besides restarting its own services
- Run database migrations and seed the initial admin account
- Start and enable all systemd services

At the end it prints your login URL and admin credentials — **save these immediately**.

---

## Post-Install: First Login

1. Open `https://your-domain.example.com` in a browser
2. Log in with the admin credentials printed by the installer
3. You're a **Platform Admin** — you can see the Admin panel in the left sidebar
4. Open **Administration → Guided setup** (`/setup`); the installer prints the address too

The installer shows the first admin's password **once** and does not keep it: from 0.97 it removes
`SEED_ADMIN_PASSWORD` from `/etc/reboot-remote/api.env` after seeding (a re-run of the seed never
changes an existing account's password). Change it after you sign in. The installer configures `ufw`
on the host only; if the server sits behind a cloud or provider firewall, open TCP 80, 443 and
21115–21119 and UDP 443 and 21116 there as well. An IP address instead of a domain gets plain HTTP,
which is for trying Rem0te out; guided setup flags it.

An install made before 0.97 still has the line. Remove it by hand:
`sudo sed -i '/^SEED_ADMIN_PASSWORD=/d' /etc/reboot-remote/api.env`.

### Guided setup (0.96)

After the first sign-in, **Administration → Guided setup** (`/setup`) walks a Platform Admin through
the eighteen parts of setting up the server, in order: your company, branding, the public address and
HTTPS, the RustDesk settings and services, the administrator account, MFA and passkeys, the approval
signer, signed agent updates, the first customer, technician access, monitoring defaults, email, the
optional PSA and AI, backups, the security review and a final health check.

- **Two paths.** *Remote support* shows only what a remote-support install needs; *Remote support and
  RMM* shows every step.
- **Each step's state is read from the server**, never ticked by hand: *Done*, *Partly checked* (it
  says what Rem0te could not check), *Needs attention*, *To do*, *Unknown* (the server could not read
  it; never done), *Check by hand* (only an operator on the server can) or *Skipped*.
- **Two steps are never Done.** Whether devices and technicians can reach RustDesk's ports from
  outside, and whether this server is backed up, are things Rem0te cannot see. The wizard says what
  to check, and those steps finish as *Partly checked* and *Check by hand*.
- **It changes nothing.** Each step names the page that holds the setting, and that page keeps its
  own checks, confirmations and audit. The only thing the wizard stores is which optional steps you
  skipped (audited as `SETUP_STEP_SKIPPED` / `SETUP_STEP_RESUMED`).
- **Optional steps can be skipped** (branding, the approval signer, signed updates, technicians,
  monitoring, email, PSA, AI, backups), and setup is complete with every one of them skipped. No PSA,
  ClientSt0r or other peer is ever needed. Required steps cannot be skipped.
- **Checks in place (0.97).** The address, email and AI steps run their own page's check without
  leaving the wizard: *Check this address* asks the address for a one-time code this server just made,
  *Send a test email* sends to your own account address, and *Test the provider* sends the fixed test
  prompt. Each is the settings page's existing route, with its own rate limit and audit; none changes a
  setting.
- **RustDesk connectivity (0.97)** counts how many enrolled devices the ID server's own peer table
  knows, read through the same shared snapshot the heartbeat uses. A device in that table reached the
  ID server from its own network. If devices are enrolled and none is known, the step needs attention
  and names the ports to open on your provider's firewall. It stays *Partly checked* otherwise: the
  relay is proven only by a relayed session. To test the ID server from outside, run
  `python3 rem0te-external-check.py --hbbs <your-host>:21116` (from `deploy/scripts`) on another
  machine.
- **It resumes.** Close it and come back, or let another Platform Admin open it: it opens at the first
  step that is not finished, because the state comes from the server, not the browser.

![Guided setup open on Email and notifications: the two paths, the eighteen steps with their states, and the step's summary, facts, what it makes available, its settings page and Skip](screenshots/guide/setup-wizard.png)

1. The two paths, and how many steps are finished and how many required ones are left. The circular
   arrow reads everything again.
2. Every step with its state. Click one to open it.
3. This step's state, read from the server.
4. What the server found, then the facts it was judged on and what to do.
5. What the step makes available once it is done.
6. The page that holds the setting. The change is made there, with that page's own checks.
7. **Skip this step**, on optional steps only. It becomes **Bring this step back**.

### Connect Rem0te to RustDesk

The installer pre-configures the RustDesk relay host to your domain and sets the public key. You can verify or change these in **Settings → RustDesk**:

- **Relay Host** — your server's domain name (e.g. `remote.example.com`)
- **Public Key** — found in `/var/lib/rustdesk-server/id_ed25519.pub` on the server

Once set, the **Download** page (`/download`) will generate install scripts pre-configured for your server.

### Create your first customer

The seed creates a Platform Admin — the Rem0te operator. Everything else hangs off a **Customer**.

1. Sign in as the Platform Admin.
2. Go to **Customers → Add Customer** and create one for your first customer.
3. Open **Users → Add person**, choose that customer, and create its **Business Owner**. Send them
   the one-time setup link that comes back. It opens `/accept-invite`, where they choose a password
   (and, if the tenant requires multi-factor, set up an authenticator); it works once and lasts 7
   days. See [Accepting an invitation](access-control.md#accepting-an-invitation-0166).
4. That owner can now add **Business Users** and set exactly what each one can do.

See [access-control.md](access-control.md) for the three-level model and the permission list.

### Onboarding checklist (0.104, 0.174)

A new customer's **Overview** opens with *Getting this customer started*, a
checklist of nine steps (six until 0.174). Each step's state is decided by the
server from what it finds for that customer, never ticked by hand:

| Step | Done when | Where it is done |
|---|---|---|
| Customer created | Always: the customer exists. | — |
| Add a site *(optional)* | The customer has an active site. | The customer's **Sites** tab |
| Group devices *(optional)* | The customer has a device group. | **Devices**, filtered to the customer → *Save filters as a rule group* |
| A way in | A deployment key or an enrolment token was ever made for the customer (a used-up, expired or revoked one still counts), or devices already joined another way. | **Deploy devices** (Platform Admin) |
| First device joins | A device is enrolled in the customer. | The customer's **Downloads** tab, or a deployment key |
| The signed agent | A device runs the signed agent, by the same rule the console uses everywhere (a signed check-in in the last seven days, or reporting signed). Devices only on the standard agent leave it *To do*, saying so. | **Devices → Full agent** |
| First inventory | A device has completed an inventory pass. A device that joined but has not reported yet is *Waiting*, never done. | — |
| First alert *(monitoring)* | An enabled monitor applies to the customer (global, or the customer's, a site's, a group's or a device's). It is done when monitoring applies, whether or not anything has broken yet. The recommended set is named. | **Settings → Monitoring** |
| Pilot patch policy *(optional)* | A patch policy is in force, or a company-wide policy exists. One awaiting approval is *Waiting*. Start from the *Pilot* template. | **Patching**, for the customer |

- **Nothing is assumed.** Without *View computers* the device steps read
  *Not visible to you*, and a Business User counts only the devices they can
  see. The first alert is counted only for someone who can see alerts or
  configure monitoring, and the pilot policy only for a Platform Admin or the
  Business Owner; anyone else reads *Not visible to you*, never done.
- **Skip, put away, start again.** A Platform Admin or the customer's
  Business Owner can skip the three optional steps, put the checklist away,
  or start it again. A skipped step that is in fact done shows as done.
  Starting again clears skips and shows the checklist; it changes nothing
  the steps are judged from. Each change is in the audit log as
  `ONBOARDING_CHANGED`.
- The **Customers** list shows each customer's progress ("3 of 9 done").

The checklist changes no setting and grants nothing: each step links to the
page that does the work, which keeps its own permissions and step-ups.

### Turn on Quick Connect (optional)

Quick Connect ships **off**. To enable temporary support sessions for machines that are not managed
devices:

1. **Settings → Quick Connect** → turn the master switch on and pick which client builds to offer.
2. Per customer: **Customers → [Customer] → Overview → Quick Connect**.
3. Per person: grant **Use Quick Connect** on their permissions. Business Owners get it implicitly.

Then send anyone who needs help to `https://<your-host>/quick`.

---

## Enrolling a Device

1. Go to **Devices → Add device** (the *Add device* link under *Devices* in the menu, the Devices page's
   *Add device* button, or the tab).
2. Pick the customer, then a site (or none), and who should be able to reach the device. The
   binding is fixed at this point — the machine that runs the link cannot choose a different
   customer or site.
3. Pick the operating system and make the install command. From 0.64 *Install links* is *Don't ask* by default;
   a Platform Admin who sets it to *Ask* has you confirm it is you first (0.33; 0.49,
   [sign-in.md](sign-in.md#install-links-and-api-keys)).
4. Choose how to install (0.64), on two tabs:
   - **Download installer.** Windows: **Download .exe**, a one-click installer — run it on the device and accept
     the administrator prompt — and the same link to copy and send. Beside it (0.65) **Download .msi**, a Windows
     Installer package with the token already in it, and the silent line `msiexec /i rem0te.msi TOKEN=<token> /qn`
     to copy. Linux and macOS: the install script as a file; run it with `sudo bash install-rustdesk.sh` (macOS:
     `install-rustdesk-macos.sh`).
   - **Command.** The one-line command for PowerShell as Administrator, or a root shell.

   All of them carry the same enrolment token: single use, expiring in 24 hours, and shown once. Downloading does
   not use it up; the device's first check-in does.

   **The .msi** (0.65) installs the same signed agent, silently, as SYSTEM, and needs the server to publish the
   signed agent ([update-signing.md](update-signing.md)) and to have `wixl` and `msibuild` (`apt-get install wixl
   msitools`); when either is missing the page says so. Uninstalling it removes only its entry in *Programs and
   Features*, never the agent. **It has never been run on real Windows.** For Group Policy, Intune or another RMM
   use a deployment key as the `TOKEN` ([deployment.md](deployment.md#windows-installer-package-msi-065)). There is
   no macOS `.pkg`: that needs Apple's tools and a Developer ID.
5. Run it on the device, or send it to the person there.
6. Leave the page open: it shows the device arriving, then its first health — online, the agent
   and its version, whether its first inventory has arrived — and links to the device and to the
   customer's monitoring policies. See [technician-guide.md](technician-guide.md) §5.

The install script on the device:
- Downloads and silently installs RustDesk
- Configures it to connect to your server
- Sets a permanent device password (disables one-time rotating passwords)
- Registers the device with Rem0te automatically

---

## Updating Rem0te

### Deploying a build by hand

```bash
pnpm build
cp -r apps/web/.next/static apps/web/.next/standalone/apps/web/.next/static

sudo rsync -a --delete --exclude 'apps/web/.next/static/' \
  apps/web/.next/standalone/ /opt/reboot-remote/web/standalone/
sudo rsync -a \
  apps/web/.next/static/ /opt/reboot-remote/web/standalone/apps/web/.next/static/

sudo rsync -a --delete apps/api/dist/ /opt/reboot-remote/api/dist/
sudo cp version.json CHANGELOG.md /opt/reboot-remote/
sudo systemctl restart reboot-remote-api reboot-remote-web
```

Note the `--exclude` on the first rsync and the missing `--delete` on the
second. Next.js requests client chunks by content hash, and a browser that
already has the app open is still asking for the **previous** build's
filenames. Deleting them mid-deploy 404s every running client, which shows up
as pages reloading themselves or bouncing back to the login screen. New builds
produce new hashes, so old files just go unreferenced — prune them during a
maintenance window, not on every deploy.

After a schema change, regenerate the deployed Prisma client too:

```bash
sudo -u reboot bash -c 'cd /opt/reboot-remote/api && ./node_modules/.bin/prisma generate'
```

### Upgrading to 0.193: signed only by default, and no unsigned Windows stub

**The update-trust setting is a choice** (`sec.legacy-trust-default`). With a
signed repository configured and nobody having chosen, the server reads it as
*Signed only* and records that once. Legacy (standard) Windows agents then get
nothing to run from the portal. A *Legacy allowed* someone chose was kept by
0.193; from 0.202 it is retired at start-up (audited once) and standard agents
are read-only until migrated. If
you still have legacy agents, read *The default is signed only once signing
is configured* in [update-signing.md](update-signing.md) before upgrading.

**The unsigned Windows bootstrap stub is gone** (`sec.legacy-installer-stub-go`).
The `.exe` the portal serves is the signed agent, or a 503 when none is
published. The old stub was built with go1.26.10 (GO-2026-6859), and nothing
serves it any more. Delete the copy an earlier install left:

```bash
sudo rm -f /opt/reboot-remote/dist/windows-installer.exe
```

### Upgrading to 0.190: Redis removed, the chat page straight to the API

0.190 changes two things the installer owns. Neither happens to a server
installed earlier until it is done by hand.

**Redis is no longer used or installed** (`ops.unused-redis-server`). Nothing
in Rem0te has connected to it since at least 0.177, when the unused `ioredis`
dependency left; sign-in is checked against PostgreSQL and rate limits are
counted in the API's memory. The installer leaves an existing `redis-server`
alone and prints how to remove it, because something else on the host may use
it. If nothing does:

```bash
cd /path/to/rem0te          # the checkout, at 0.190 or later
# 1. The API unit no longer waits for redis.service.
sudo cp deploy/systemd/reboot-remote-api.service /etc/systemd/system/
sudo systemctl daemon-reload
# 2. The setting nothing reads (a leftover line is ignored, but remove it).
sudo sed -i '/^REDIS_URL=/d' /etc/reboot-remote/api.env
sudo systemctl restart reboot-remote-api
# 3. The server itself.
sudo systemctl disable --now redis-server
sudo apt-get purge -y redis-server redis-tools
```

**Caddy sends `/assist/*` straight to the API** (`ops.next-rewrite-body-limit`).
The tray's chat page is the API's (`/api/v1/assist/*`). It used to go through
the web app's rewrite, and Next 16 forwards a rewritten body through a 10 MB
clone, so a chat file within a few hundred bytes of the 10 MiB cap arrived cut.
In `/etc/caddy/Caddyfile`, in the site block that has `handle /api/*` (and in
the plain-HTTP site, if the server has one), add:

```
    handle /assist/* {
        rewrite * /api/v1{uri}
        reverse_proxy localhost:3001
    }
```

then check and reload:

```bash
sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
sudo systemctl reload caddy
curl -s -o /dev/null -w '%{http_code}\n' https://your-domain/assist/chat   # 200
```

The page, its script and its cookie are unchanged: the browser still asks for
`/assist/…`, and the cookie still names `Path=/assist`.

A Caddyfile written by `install.sh` 0.189 also has the domain where the
access log's redaction should keep the `?token=` prefix: the generated line
reads `"<your domain>REDACTED"` instead of `"${1}REDACTED"` (the heredoc
expanded `${1}`, the script's first argument). The secret was still removed.
While editing, change both `REDACTED` replacements in that file's
`request>uri multi_regexp` block to `"${1}REDACTED"`, as in
`deploy/caddy/Caddyfile`.

### Upgrading to 0.185: the host helper and the API sandbox

0.185 takes sudo away from the API and puts its systemd sandbox back
([Server security](server-security.md#the-host-helper-0185)). A server
installed earlier keeps its sudoers file and, if its API unit was edited to
make sudo work, an API with no sandbox, until these steps are run as root
from a checkout at 0.185 or later (re-running `deploy/scripts/install.sh`
does the same):

```bash
cd /path/to/rem0te
# 1. The helper and its two units.
sudo install -m 0755 -o root -g root deploy/sbin/rem0te-hostd /usr/local/sbin/rem0te-hostd
sudo install -m 0755 -o root -g root deploy/sbin/rem0te-f2b /usr/local/sbin/rem0te-f2b
sudo install -m 0755 -o root -g root deploy/sbin/rem0te-rustdesk-server-upgrade /usr/local/sbin/rem0te-rustdesk-server-upgrade
sudo cp deploy/systemd/rem0te-hostd.socket deploy/systemd/rem0te-hostd@.service /etc/systemd/system/
# 2. The shipped API unit (its sandbox), replacing any hand-edited copy and drop-in.
sudo cp deploy/systemd/reboot-remote-api.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now rem0te-hostd.socket
# 3. No sudo for the API user.
sudo rm -f /etc/sudoers.d/reboot-remote
sudo systemctl restart reboot-remote-api
# 4. Check: Security → Server security shows "The API runs in the shipped
#    systemd sandbox" as passing, and fail2ban is readable again.
journalctl -t rem0te-hostd -n 20
```

### Upgrading a server installed before 0.18.22

0.18.22 changed three things the installer owns, so a server set up earlier
keeps the old behaviour until they are re-applied. Each one was a finding in
that release's security review ([SECURITY-AUDIT.md](SECURITY-AUDIT.md)).

```bash
cd /path/to/rem0te          # the checkout, at 0.18.22 or later

# 1. The root-owned wrappers. (From 0.185 no sudoers file at all: see
#    "Upgrading to 0.185" below, which installs the host helper.)
sudo install -m 0755 -o root -g root deploy/sbin/rem0te-f2b /usr/local/sbin/
sudo install -m 0755 -o root -g root deploy/sbin/rem0te-rustdesk-server-upgrade /usr/local/sbin/
sudo rm -rf /var/lib/reboot-remote/rustdesk-server

# 2. Next.js on loopback only.
sudo cp deploy/systemd/reboot-remote-web.service /etc/systemd/system/
echo 'HOSTNAME=127.0.0.1' | sudo tee -a /etc/reboot-remote/web.env
sudo systemctl daemon-reload && sudo systemctl restart reboot-remote-web

# 3. Caddy: replace the plain-HTTP site on the server's IP with a redirect,
#    and serve /uploads with the sandboxing headers in deploy/caddy/Caddyfile.
```

Until step 1 is done the Security page's fail2ban controls still work (the API
falls back to `fail2ban-client`), but the RustDesk server upgrade on the
Updates page refuses to run and says why.

**Devices enrolled before device secrets existed** (0.13.0) no longer bind a
secret from their first heartbeat. They keep reporting online, but nothing they
send is trusted until their installer is re-run from an enrollment link. The
device's Specs tab says *This device cannot report its specs yet* for these.

### Upgrading the panel

The panel never upgrades itself (0.163). The in-app updater that used to sit
behind `ALLOW_IN_APP_UPDATE` was removed: it deployed only the web app (no
API, no migrations, no Prisma client), refused every published release
because the tags are not signed annotated tags, and was started by a GET with
no fresh confirmation or audit row. `ALLOW_IN_APP_UPDATE`, `SOURCE_DIR`,
`UPDATE_SIGNING_KEY_FINGERPRINT` and `UPDATE_GNUPGHOME` are no longer read;
remove them from `api.env`.

Upgrade, and recover from a failed upgrade, with
[the documented path in updates.md](updates.md#upgrading-the-panel). The
Updates page still checks for a newer release, read-only, and shows the
panel, installer and agent versions separately.

---

## Manual Installation

If you want to understand each step or run it on a non-standard setup:

### 1. System dependencies

```bash
apt-get update
apt-get install -y nodejs npm postgresql caddy fail2ban
```

The pnpm bootstrap requires Node.js 22.13 or newer. The automated installer uses the lockfile in `deploy/pnpm-bootstrap` when pnpm is absent and leaves an existing pnpm installation alone.

Node.js 22+ is required (0.196.0; Node 20 reached end of life on 2026-04-30). A host still on 20 moves to 22 by rerunning `deploy/scripts/install.sh`. The installer needs HTTPS access to `raw.githubusercontent.com` for the pinned NodeSource script. If the checksum fails, stop and verify the source before retrying. After a manual Node upgrade, run `sudo npm rebuild` in `/opt/reboot-remote/api` and restart the API, web and approval signer units. Install via [NodeSource](https://github.com/nodesource/distributions) if your distro ships an older version.

### 2. RustDesk server

```bash
# Download latest hbbs and hbbr .deb packages from:
# https://github.com/rustdesk/rustdesk-server/releases

dpkg -i rustdesk-server-hbbs_*.deb rustdesk-server-hbbr_*.deb
systemctl enable --now rustdesk-hbbs rustdesk-hbbr

# Get the generated public key (used in your .env)
cat /var/lib/rustdesk-server/id_ed25519.pub
```

### 3. Database

```bash
sudo -u postgres psql -c "CREATE USER reboot WITH PASSWORD 'your-password';"
sudo -u postgres psql -c "CREATE DATABASE reboot_remote OWNER reboot;"
```

### 4. Application

```bash
git clone https://github.com/agit8or1/rem0te
cd rem0te

# Use the locked pnpm in this shell
npm ci --prefix deploy/pnpm-bootstrap --ignore-scripts --engine-strict --no-audit --no-fund
export PATH="$PWD/deploy/pnpm-bootstrap/node_modules/.bin:$PATH"
pnpm install --frozen-lockfile

# Configure API
cp apps/api/.env.example apps/api/.env
# Edit apps/api/.env — see the file for descriptions of each variable

# Build
pnpm --filter api build
pnpm --filter web build

# Database migrations
cd apps/api
npx prisma migrate deploy
npx prisma db seed
```

### 5. Systemd services

Copy the unit files from `deploy/systemd/` to `/etc/systemd/system/` and point them at the right paths.

The API reads its config from an env file (typically `/etc/reboot-remote/api.env`). Set `EnvironmentFile=` in the unit to point there.

### 6. Reverse proxy

See `deploy/caddy/` for a working Caddyfile, or adapt it for nginx/Traefik. The API runs on port 3001 and the web app on port 3000. Route `/api/*` to 3001, `/assist/*` to 3001 as `/api/v1/assist/*` (the tray's chat page; through the web app's rewrite a chat file near the 10 MiB cap is cut), and everything else to 3000.

---

## Configuration Reference

All configuration is via environment variables. See `apps/api/.env.example` for a fully commented example.

**Required variables:**

| Variable | Description |
|----------|-------------|
| `DATABASE_URL` | PostgreSQL connection string |
| `JWT_SECRET` | Random secret for signing JWTs — min 32 chars |
| `LAUNCHER_TOKEN_SECRET` | Random secret for desktop launcher tokens |
| `ENCRYPTION_KEY` | 64 hex chars (32 bytes) for AES-256-GCM — encrypts TOTP secrets |
| `FRONTEND_URL` | Public URL of the web app (e.g. `https://remote.example.com`). The starting value of the [public address](#public-address) |
| `PUBLIC_API_URL` | Public URL of the API — usually same as `FRONTEND_URL` |

Generate secrets with:
```bash
openssl rand -hex 32   # for JWT_SECRET, LAUNCHER_TOKEN_SECRET
openssl rand -hex 32   # for ENCRYPTION_KEY (must be exactly 64 hex chars)
```

**Data retention (0.34).** Finished commands and diagnostics are deleted after 90 days, inventory changes and
resolved alerts after 400, by a sweep inside the API (`RETENTION_SWEEP=off` stops it). The audit log is never
pruned. Every window is a `RETENTION_*_DAYS` variable with a floor and a ceiling; see
[data-retention.md](data-retention.md), and Administration → System status for what each table holds now.

---

## Public address

*Settings → General → Public address* (Platform Admin, needs [step-up](sign-in.md#step-up) `platform.configure`). Added in v0.21.

This is the address people use to reach the server, such as `https://remote.example.com`. Every install has its own, and it ends up in things that leave the server:

- customer support links and the SSO redirect after sign-in;
- the passkey relying party, unless `WEBAUTHN_RP_ID` pins it;
- launcher deep links, Quick Connect and Connect downloads, the Windows installer download and the diagnostics helper;
- the only origin the API accepts cross-origin requests from (CORS).

**Order of precedence:** the setting, if one is saved; otherwise `FRONTEND_URL` (web) and `PUBLIC_API_URL` (API) from `/etc/reboot-remote/api.env`; otherwise the development defaults. The settings card shows which one is in force. Clearing the setting goes back to the environment. One address serves both the web app and the API, as the supported reverse-proxy layout puts both on one host. An install that serves them from different hosts leaves the setting empty and keeps the two variables.

**Saving checks the address first.** The server requests `<address>/api/v1/public/address-probe/<nonce>` with a nonce only this server knows, without following redirects, so a saved address is known to lead back here. If the check fails (DNS not switched yet, or the server cannot reach its own public address because the router does not support hairpin NAT), the card says why and offers *Save anyway*. In production the address must be `https://`, as installers and passkeys refuse plain http.

**What changes when it changes:**

- New links, downloads and installers use the new address at once. A support link already sent to a customer, or a Connect script already downloaded, still names the old one.
- **Passkeys** are bound to the host name. If `WEBAUTHN_RP_ID` is not set, every registered passkey stops working when the host name changes; the card says how many there are.
- **SSO:** the redirect URI registered at each provider must be updated to `<new address>/api/v1/auth/sso/callback`.
- **Enrolled devices are not affected.** They check in through the RustDesk relay host (*Settings → RustDesk*), not this address.

If a wrong address is saved, put it right from the card, or clear it from the server with `node dist/cli/auth-recovery.js --clear-public-url --yes` (see [sign-in.md](sign-in.md#recovery)). The API picks up the change within a minute, without a restart.

---

## Firewall (ufw)

The installer does this for you, using whatever port `sshd` listens on. By hand:

```bash
ufw allow 22/tcp        # SSH
ufw allow 80/tcp        # HTTP
ufw allow 443/tcp       # HTTPS
ufw allow 21115/tcp     # RustDesk
ufw allow 21116/tcp
ufw allow 21116/udp
ufw allow 21117/tcp
ufw allow 21118:21119/tcp  # RustDesk websocket (optional)
ufw default deny incoming
ufw enable
```

---

## Troubleshooting

**Services not starting:**
```bash
journalctl -u reboot-remote-api -n 50
journalctl -u reboot-remote-web -n 50
```

**Database connection errors:**
```bash
# Verify DATABASE_URL is correct in /etc/reboot-remote/api.env
sudo -u postgres psql -c "\l"   # list databases
```

**RustDesk clients can't connect:**

See **[troubleshooting.md](troubleshooting.md)** — the connect failures have
their own page, because the message RustDesk shows almost never names the
component that produced it.

Quickest first move:

```bash
sudo deploy/scripts/hbbs-probe.py <rustdesk-id>
```

`ONLINE` means the server and device are both fine and the problem is the
client you are connecting *from*.

**Reset admin password:**
```bash
# Generate a new argon2 hash
node -e "require('argon2').hash('NewPassword123').then(h => console.log(h))"

# Update in database
sudo -u postgres psql reboot_remote -c \
  "UPDATE \"User\" SET password = 'HASH' WHERE email = 'admin@example.com';"
```

---

## Directory Layout (production)

```
/opt/reboot-remote/
  api/         API build (dist/ + node_modules)
  web/         Web app (Next.js standalone)
  dist/        Empty from 0.193 (held the unsigned Windows bootstrap stub; delete any copy)
  version.json Current version info

/etc/reboot-remote/
  api.env      API environment (secrets — mode 600)
  web.env      Web environment

/var/log/reboot-remote/
  api.log
  web.log

/var/lib/rustdesk-server/
  id_ed25519      RustDesk private key
  id_ed25519.pub  RustDesk public key
```

## GeoIP database (dashboard map)

The dashboard's device map (at the bottom of the dashboard; *Hide device locations* folds it away per browser)
resolves addresses offline. The database is ~124 MB
and is **not** in the repository:

```bash
sudo scripts/update-geoip.sh
sudo systemctl restart reboot-remote-api
```

Without it the API logs a warning at startup and every device is reported as
"unlocatable" — the dashboard still works, the map just has nothing to show.

The data is DB-IP City Lite (CC BY 4.0), refreshed monthly and requiring no
licence key. Re-run the script periodically; the attribution DB-IP's licence
requires is rendered on the map itself. `GEOIP_DB_PATH` overrides the location.

