#!/usr/bin/env bash
# Rem0te — fully automated installer
# Usage: sudo bash deploy/scripts/install.sh <domain> [admin@email.com]
# Example: sudo bash deploy/scripts/install.sh remote.example.com admin@example.com
#
# Tested on Ubuntu 22.04 / Debian 12
set -euo pipefail

# ─── Arguments ───────────────────────────────────────────────────────────────
DOMAIN="${1:-}"
ADMIN_EMAIL="${2:-}"

[[ $EUID -eq 0 ]] || { echo "Run as root: sudo $0 <domain> [admin@email]"; exit 1; }
[[ -n "${DOMAIN}" ]] || { echo "Usage: sudo $0 <domain> [admin@email]"; exit 1; }

REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
INSTALL_DIR=/opt/reboot-remote
CONFIG_DIR=/etc/reboot-remote
LOG_DIR=/var/log/reboot-remote

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()    { echo -e "${GREEN}[INFO]${NC} $*"; }
step()    { echo -e "${CYAN}[STEP]${NC} $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC} $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

# Detect IP address vs domain name — IPs use plain HTTP
if [[ "${DOMAIN}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  SCHEME="http"
  COOKIE_SECURE="false"
  info "IP address detected — using plain HTTP (no TLS)"
  warn "Plain HTTP is for trying Rem0te out. Use a domain name for HTTPS; guided setup (/setup) flags this address."
else
  SCHEME="https"
  COOKIE_SECURE="true"
fi

echo -e "${CYAN}"
echo "  ██████╗ ███████╗██████╗  ██████╗  ██████╗ ████████╗"
echo "  ██╔══██╗██╔════╝██╔══██╗██╔═══██╗██╔═══██╗╚══██╔══╝"
echo "  ██████╔╝█████╗  ██████╔╝██║   ██║██║   ██║   ██║   "
echo "  ██╔══██╗██╔══╝  ██╔══██╗██║   ██║██║   ██║   ██║   "
echo "  ██║  ██║███████╗██████╔╝╚██████╔╝╚██████╔╝   ██║   "
echo "  ╚═╝  ╚═╝╚══════╝╚═════╝  ╚═════╝  ╚═════╝    ╚═╝   "
echo -e "${NC}"
info "Installing Rem0te on domain: ${DOMAIN}"
[[ -n "${ADMIN_EMAIL}" ]] && info "Admin email: ${ADMIN_EMAIL}"
echo ""

# ─── System packages ─────────────────────────────────────────────────────────
step "Installing system packages…"
apt-get update -qq
apt-get install -y -qq \
  curl wget gnupg ca-certificates \
  build-essential git \
  postgresql postgresql-contrib \
  redis-server \
  fail2ban ufw \
  debian-keyring debian-archive-keyring apt-transport-https

# ─── Node.js 20 ──────────────────────────────────────────────────────────────
if ! command -v node &>/dev/null || [[ "$(node -v | cut -d. -f1 | tr -d 'v')" -lt 20 ]]; then
  step "Installing Node.js 20…"
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
  apt-get install -y nodejs
else
  info "Node.js $(node -v) already installed."
fi

# ─── pnpm ────────────────────────────────────────────────────────────────────
if ! command -v pnpm &>/dev/null; then
  step "Installing pnpm…"
  npm install -g pnpm
else
  info "pnpm $(pnpm -v) already installed."
fi

# ─── RustDesk Server ─────────────────────────────────────────────────────────
step "Installing RustDesk Server (hbbs + hbbr)…"
RUSTDESK_DATA="/var/lib/rustdesk-server"

# Latest rustdesk-server release, validated before it is interpolated into a
# download URL: an unexpected tag ("v1.1.16", an API error body, an empty
# string) would otherwise produce a 404 that wget swallows and dpkg reports as
# a corrupt archive, several steps away from the actual cause.
RUSTDESK_VERSION=$(curl -s https://api.github.com/repos/rustdesk/rustdesk-server/releases/latest \
  | grep '"tag_name"' | head -1 | cut -d'"' -f4 | sed 's/^v//')
[[ "${RUSTDESK_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || RUSTDESK_VERSION="1.1.16"

INSTALLED_RUSTDESK=""
command -v hbbs &>/dev/null && INSTALLED_RUSTDESK=$(hbbs --version 2>/dev/null | awk '{print $NF}')

# Re-running this script used to leave an existing hbbs untouched at whatever
# version first installed it, however old. That is how a deployment sat on
# 1.1.15 long after 1.1.16 shipped — and 1.1.15 accepts the WebSocket upgrade
# on 21118/21119 then immediately drops the connection, so the /ws/id and
# /ws/relay routes Caddy serves for port-restricted sites were dead with no
# error anywhere to say why. Converge to the release this script targets.
if [[ -z "${INSTALLED_RUSTDESK}" ]] \
   || [[ "$(printf '%s\n' "${INSTALLED_RUSTDESK}" "${RUSTDESK_VERSION}" | sort -V | head -1)" != "${RUSTDESK_VERSION}" \
         && "${INSTALLED_RUSTDESK}" != "${RUSTDESK_VERSION}" ]]; then
  ARCH="amd64"
  [[ "$(uname -m)" == "aarch64" ]] && ARCH="arm64"

  if [[ -n "${INSTALLED_RUSTDESK}" ]]; then
    # dpkg restarts hbbs, and hbbs keeps its online-peer map in memory only, so
    # every endpoint reads as offline until its next registration (~30s). A
    # Connect attempt inside that window fails with "the target device is
    # offline or does not exist" and looks exactly like a broken endpoint.
    info "Upgrading rustdesk-server ${INSTALLED_RUSTDESK} → ${RUSTDESK_VERSION} (endpoints re-register within ~30s)…"
  else
    info "Downloading rustdesk-server v${RUSTDESK_VERSION} (.deb)…"
  fi

  wget -q -O /tmp/rustdesk-hbbs.deb \
    "https://github.com/rustdesk/rustdesk-server/releases/download/${RUSTDESK_VERSION}/rustdesk-server-hbbs_${RUSTDESK_VERSION}_${ARCH}.deb"
  wget -q -O /tmp/rustdesk-hbbr.deb \
    "https://github.com/rustdesk/rustdesk-server/releases/download/${RUSTDESK_VERSION}/rustdesk-server-hbbr_${RUSTDESK_VERSION}_${ARCH}.deb"

  DEBIAN_FRONTEND=noninteractive dpkg -i /tmp/rustdesk-hbbs.deb /tmp/rustdesk-hbbr.deb
  rm -f /tmp/rustdesk-hbbs.deb /tmp/rustdesk-hbbr.deb
else
  info "RustDesk server already at ${INSTALLED_RUSTDESK}."
fi

# Start hbbs briefly to generate keypair if not already generated
if [[ ! -f "${RUSTDESK_DATA}/id_ed25519.pub" ]]; then
  info "Generating RustDesk keypair…"
  systemctl start rustdesk-hbbs
  sleep 4
fi

RUSTDESK_PUBLIC_KEY=""
if [[ -f "${RUSTDESK_DATA}/id_ed25519.pub" ]]; then
  RUSTDESK_PUBLIC_KEY=$(cat "${RUSTDESK_DATA}/id_ed25519.pub")
  info "RustDesk public key: ${RUSTDESK_PUBLIC_KEY}"
fi

# Lock hbbs/hbbr to the server key. Done as systemd drop-ins because the
# rustdesk-server .deb owns these units — an in-place edit is silently reverted
# on package upgrade, which would reopen registration and the relay to anyone.
# Runs after keypair generation above so "-k _" always has id_ed25519.pub to
# resolve against.
step "Locking RustDesk to the server key…"
for D in "${REPO_DIR}/deploy/systemd/"*.service.d; do
  [[ -d "${D}" ]] || continue
  UNIT_D="/etc/systemd/system/$(basename "${D}")"
  install -d -m 755 "${UNIT_D}"
  for F in "${D}"/*.conf; do
    sed "s|__DOMAIN__|${DOMAIN}|g" "${F}" > "${UNIT_D}/$(basename "${F}")"
    chmod 644 "${UNIT_D}/$(basename "${F}")"
  done
done
systemctl daemon-reload

systemctl enable rustdesk-hbbs rustdesk-hbbr
# restart rather than start: the keypair-generation step above may already have
# left hbbs running with the pre-drop-in ExecStart.
systemctl restart rustdesk-hbbs rustdesk-hbbr || true

# ─── Caddy ───────────────────────────────────────────────────────────────────
if ! command -v caddy &>/dev/null; then
  step "Installing Caddy…"
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
    | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
    | tee /etc/apt/sources.list.d/caddy-stable.list
  apt-get update -qq
  apt-get install -y caddy
else
  info "Caddy $(caddy version) already installed."
fi

# ─── System user ─────────────────────────────────────────────────────────────
if ! id reboot &>/dev/null; then
  step "Creating system user 'reboot'…"
  useradd --system --no-create-home --shell /bin/false reboot
fi

# ─── Directories ─────────────────────────────────────────────────────────────
step "Creating directories…"
mkdir -p "${INSTALL_DIR}/api" "${INSTALL_DIR}/web"
mkdir -p "${CONFIG_DIR}"
mkdir -p "${LOG_DIR}"
chmod 750 "${CONFIG_DIR}"

# ─── PostgreSQL ───────────────────────────────────────────────────────────────
step "Configuring PostgreSQL…"
systemctl enable --now postgresql

DB_PASSWORD=$(openssl rand -hex 32)
sudo -u postgres psql -c "CREATE USER reboot WITH PASSWORD '${DB_PASSWORD}';" 2>/dev/null || \
  sudo -u postgres psql -c "ALTER USER reboot WITH PASSWORD '${DB_PASSWORD}';"
sudo -u postgres psql -c "CREATE DATABASE reboot_remote OWNER reboot;" 2>/dev/null || \
  warn "Database reboot_remote already exists, skipping creation."

# ─── Redis ───────────────────────────────────────────────────────────────────
step "Configuring Redis…"
systemctl enable --now redis-server

# ─── Generate secrets ────────────────────────────────────────────────────────
step "Generating application secrets…"
JWT_SECRET=$(openssl rand -hex 32)
LAUNCHER_SECRET=$(openssl rand -hex 32)
ENCRYPTION_KEY=$(openssl rand -hex 32)
ADMIN_PASSWORD=$(openssl rand -base64 16 | tr -d '/')

# Use provided admin email or derive one from domain
if [[ -z "${ADMIN_EMAIL}" ]]; then
  ADMIN_EMAIL="admin@${DOMAIN}"
fi

# ─── Write environment files ──────────────────────────────────────────────────
step "Writing configuration files…"
cat > "${CONFIG_DIR}/api.env" << EOF
NODE_ENV=production
PORT=3001
FRONTEND_URL=${SCHEME}://${DOMAIN}
PUBLIC_API_URL=${SCHEME}://${DOMAIN}
DATABASE_URL=postgresql://reboot:${DB_PASSWORD}@localhost:5432/reboot_remote
REDIS_URL=redis://localhost:6379
JWT_SECRET=${JWT_SECRET}
JWT_EXPIRES_IN=8h
LAUNCHER_TOKEN_SECRET=${LAUNCHER_SECRET}
ENCRYPTION_KEY=${ENCRYPTION_KEY}
COOKIE_SECURE=${COOKIE_SECURE}
SEED_ADMIN_EMAIL=${ADMIN_EMAIL}
SEED_ADMIN_PASSWORD=${ADMIN_PASSWORD}
VERSION_FILE=${INSTALL_DIR}/version.json
PROJECT_ROOT=${INSTALL_DIR}
EOF
chmod 600 "${CONFIG_DIR}/api.env"

cat > "${CONFIG_DIR}/web.env" << EOF
NODE_ENV=production
PORT=3000
HOSTNAME=127.0.0.1
NEXT_PUBLIC_API_URL=${SCHEME}://${DOMAIN}
EOF
chmod 600 "${CONFIG_DIR}/web.env"

# ─── Caddyfile ───────────────────────────────────────────────────────────────
step "Configuring Caddy for ${DOMAIN}…"
[[ -f /etc/caddy/Caddyfile ]] && \
  cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.bak 2>/dev/null || true

if [[ "${SCHEME}" == "http" ]]; then
  # Plain HTTP for IP-based installs (no TLS)
  cat > /etc/caddy/Caddyfile << EOF
http://${DOMAIN} {
    handle /api/* {
        reverse_proxy localhost:3001 {
            transport http {
                response_header_timeout 300s
            }
        }
    }

    handle /* {
        reverse_proxy localhost:3000 {
            header_up Host {http.request.header.host}
        }
    }

    header {
        X-Content-Type-Options nosniff
        X-Frame-Options DENY
        -Server
    }

    encode gzip

    log {
        output file /var/log/caddy/reboot-remote.log
        format json
    }
}
EOF
else
  # HTTPS with automatic TLS via Let's Encrypt
  # The bare IP redirects to the domain rather than serving plain HTTP
  SERVER_IP=$(hostname -I | awk '{print $1}')
  cat > /etc/caddy/Caddyfile << EOF
# LAN access via IP: redirect to the domain. This used to serve the whole
# console and API over plain HTTP, which put every LAN sign-in on the wire
# in cleartext.
http://${SERVER_IP} {
    redir https://${DOMAIN}{uri} permanent
}

# External access via domain (HTTPS with auto TLS)
${DOMAIN} {
    # Uploaded branding. Served as inert files: a logo has no business running
    # script, and these are same-origin with the console.
    handle /uploads/* {
        root * /opt/reboot-remote
        header Content-Security-Policy "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; sandbox"
        header X-Content-Type-Options nosniff
        file_server
    }

    handle /api/* {
        reverse_proxy localhost:3001 {
            transport http {
                response_header_timeout 300s
            }
        }
    }

    handle /* {
        reverse_proxy localhost:3000 {
            header_up Host {http.request.header.host}
        }
    }

    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
        X-Content-Type-Options nosniff
        X-Frame-Options DENY
        Referrer-Policy strict-origin-when-cross-origin
        -Server
    }

    encode gzip

    log {
        output file /var/log/caddy/reboot-remote.log
        format json
    }
}
EOF
fi

# ─── fail2ban ─────────────────────────────────────────────────────────────────
step "Configuring fail2ban for HTTP login protection…"

# Filter: watch Caddy JSON access log for repeated 401/429 on the login endpoint
mkdir -p /etc/fail2ban/filter.d
cat > /etc/fail2ban/filter.d/reboot-remote.conf << 'EOF'
[Definition]
failregex = "remote_ip":"<HOST>".*"uri":"/api/v[0-9]+/auth/login".*"status":(401|429)
            "remote_ip":"<HOST>".*"status":(401|429).*"uri":"/api/v[0-9]+/auth/login"
ignoreregex =
datepattern = "ts":%%s\.%%f
              "ts":%%s
EOF

# Jail: ban IPs that fail login 5 times in 5 minutes for 1 hour
cat > /etc/fail2ban/jail.d/reboot-remote.conf << 'EOF'
[reboot-remote]
enabled  = true
filter   = reboot-remote
logpath  = /var/log/caddy/reboot-remote.log
maxretry = 5
findtime = 300
bantime  = 3600
action   = iptables-multiport[name=reboot-remote, port="80,443", protocol=tcp]
EOF

systemctl enable fail2ban
systemctl restart fail2ban || true

# ─── Firewall ────────────────────────────────────────────────────────────────
# Default-deny inbound, then exactly what Rem0te serves: SSH, the portal, and
# RustDesk's ports. Without this the API's own port, Next.js on 3000 and
# anything else that ever binds a wildcard address is one misconfiguration
# from being public. SSH is allowed on whatever port sshd actually listens on,
# so a non-default port does not lock the installer's own session out.
if command -v ufw >/dev/null 2>&1; then
  step "Configuring firewall (ufw)…"
  SSH_PORTS=$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | sort -u)
  for p in ${SSH_PORTS:-22}; do ufw allow "${p}/tcp" >/dev/null; done
  ufw allow 80/tcp >/dev/null
  ufw allow 443/tcp >/dev/null
  ufw allow 443/udp >/dev/null          # HTTP/3
  ufw allow 21115:21117/tcp >/dev/null  # hbbs NAT test + rendezvous, hbbr relay
  ufw allow 21116/udp >/dev/null        # hbbs rendezvous (UDP)
  ufw allow 21118:21119/tcp >/dev/null  # hbbs/hbbr websocket
  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  ufw --force enable >/dev/null
else
  warn "ufw is not installed; leaving the firewall as it is. Allow only 22, 80, 443 and 21115-21119."
fi

# ─── Build application from source ───────────────────────────────────────────
step "Installing dependencies…"
cd "${REPO_DIR}"
pnpm install --no-frozen-lockfile

step "Generating Prisma client…"
cd "${REPO_DIR}/apps/api"
npx prisma generate
cd "${REPO_DIR}"

step "Building API…"
pnpm --filter api build

step "Building Web…"
# Inject public env var at build time
INTERNAL_API_URL="http://localhost:3001" pnpm --filter @reboot-remote/web build

# ─── The API's production manifest (0.177) ──────────────────────────────────
# The target installs the API's runtime dependencies with npm, from a manifest
# generated by scripts/make-prod-manifest.mjs (what `pnpm deploy:manifest`
# runs), never from apps/api/package.json: that file's devDependencies carry a
# peer conflict pnpm tolerates and npm refuses, and its pnpm-style overrides
# mean nothing to npm. Generate it in a scratch directory and make npm resolve
# it there, BEFORE anything under ${INSTALL_DIR} is touched: a tree npm cannot
# resolve stops the install here, with the running release still in place.
step "Generating the API's production manifest…"
PROD_MANIFEST_DIR="$(mktemp -d)"
node "${REPO_DIR}/scripts/make-prod-manifest.mjs" -o "${PROD_MANIFEST_DIR}/package.json" >/dev/null \
  || error "could not generate the API's production manifest"
step "Checking that npm can resolve it…"
# The exit code is what counts, not the output (piping npm into tail would
# exit 0 whatever npm thought of the tree).
(cd "${PROD_MANIFEST_DIR}" && npm install --omit=dev --package-lock-only --ignore-scripts --no-audit --no-fund --quiet) \
  || error "npm cannot resolve the API's production manifest; nothing under ${INSTALL_DIR} was changed"

# ─── Deploy built artifacts ───────────────────────────────────────────────────
step "Deploying API to ${INSTALL_DIR}/api…"
rsync -a --delete \
  "${REPO_DIR}/apps/api/dist/" \
  "${INSTALL_DIR}/api/dist/"
rsync -a --delete \
  "${REPO_DIR}/apps/api/prisma/" \
  "${INSTALL_DIR}/api/prisma/"
# The generated manifest and the lockfile npm just resolved, never
# apps/api/package.json (above).
cp "${PROD_MANIFEST_DIR}/package.json" "${PROD_MANIFEST_DIR}/package-lock.json" "${INSTALL_DIR}/api/"
rm -rf "${PROD_MANIFEST_DIR}"
cp "${REPO_DIR}/apps/api/tsconfig.json" "${INSTALL_DIR}/api/" 2>/dev/null || true
cp "${REPO_DIR}/version.json" "${INSTALL_DIR}/version.json"
# The About page reads Release History straight out of the shipped CHANGELOG,
# so it has to land at PROJECT_ROOT alongside version.json.
cp "${REPO_DIR}/CHANGELOG.md" "${INSTALL_DIR}/CHANGELOG.md"
# 0.163: record which installer last ran, so the Updates page can show the
# installer's version apart from the panel's (a hand upgrade by rsync moves
# version.json but not this). Read by the API strictly; nothing else.
INSTALLER_VERSION=$(node -e 'const v=require(process.argv[1]).version;if(!/^\d+\.\d+\.\d+$/.test(v))process.exit(1);process.stdout.write(v)' "${REPO_DIR}/version.json") \
  || error "version.json has no x.y.z version"
INSTALLER_COMMIT=$(git -C "${REPO_DIR}" rev-parse HEAD 2>/dev/null || true)
[[ "${INSTALLER_COMMIT}" =~ ^[0-9a-f]{40}$ ]] || INSTALLER_COMMIT=""
printf '{"installerVersion":"%s","commit":%s,"installedAt":"%s"}\n' "${INSTALLER_VERSION}" \
  "$([[ -n ${INSTALLER_COMMIT} ]] && printf '"%s"' "${INSTALLER_COMMIT}" || printf null)" \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "${INSTALL_DIR}/install-record.json"
mkdir -p "${INSTALL_DIR}/dist"
cp "${REPO_DIR}/dist/windows-installer.exe" "${INSTALL_DIR}/dist/windows-installer.exe"

# Install production-only node_modules for API, from the resolved lockfile.
# The prisma CLI the migrations below need is in the generated manifest's
# dependencies, pinned to @prisma/client's own range, so no separate
# install of the prisma CLI (which rewrote the manifest and fetched the newest
# prisma) is needed.
cd "${INSTALL_DIR}/api"
npm install --omit=dev --no-audit --no-fund --quiet \
  || error "npm install --omit=dev failed in ${INSTALL_DIR}/api"

step "Deploying Web to ${INSTALL_DIR}/web…"
# Next.js monorepo standalone output: preserve full directory structure
# so that pnpm symlinks (relative paths) remain valid
rm -rf "${INSTALL_DIR}/web"
mkdir -p "${INSTALL_DIR}/web"
rsync -a --delete \
  "${REPO_DIR}/apps/web/.next/standalone/" \
  "${INSTALL_DIR}/web/standalone/"
# Copy static assets into the nested app's .next dir
mkdir -p "${INSTALL_DIR}/web/standalone/apps/web/.next/static"
rsync -a --delete \
  "${REPO_DIR}/apps/web/.next/static/" \
  "${INSTALL_DIR}/web/standalone/apps/web/.next/static/"
# Copy public dir if it exists
if [ -d "${REPO_DIR}/apps/web/public" ]; then
  rsync -a --delete \
    "${REPO_DIR}/apps/web/public/" \
    "${INSTALL_DIR}/web/standalone/apps/web/public/"
fi
# No npm install needed — standalone bundles its own node_modules

# ─── Permissions ─────────────────────────────────────────────────────────────
chown -R reboot:reboot "${INSTALL_DIR}" "${LOG_DIR}"

# ─── systemd units ───────────────────────────────────────────────────────────
step "Installing systemd units…"
cp "${REPO_DIR}/deploy/systemd/"*.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable reboot-remote-api reboot-remote-web caddy

# ─── sudoers ─────────────────────────────────────────────────────────────────
# Principle: every rule below is the EXACT command line the API runs. No
# wildcards on install, no wildcards on caddy config paths, no wildcards on
# reload/restart targets. A compromise of the Node process must not translate
# to arbitrary package installation or arbitrary systemd control.
step "Configuring sudoers for service management…"
cat > /etc/sudoers.d/reboot-remote << 'EOF'
# Reboot Remote — narrowly-scoped sudo grants
# fail2ban management goes through a root-owned wrapper that checks the whole
# argument list, anchored, one shape per operation. Per-subcommand rules here
# were not enough: in sudoers `*` also matches spaces, so a pattern like
# `set [a-zA-Z0-9_-]* banip …*` also matched `set <jail> action <a> actionban
# '<cmd>' banip 1` — and actionban runs its command as root. See
# deploy/sbin/rem0te-f2b.
reboot ALL=(root) NOPASSWD: /usr/local/sbin/rem0te-f2b
# One-time initial install of fail2ban only
reboot ALL=(root) NOPASSWD: /usr/bin/apt-get install -y fail2ban
# OS update workflow (admin-triggered)
reboot ALL=(root) NOPASSWD: /usr/bin/apt-get update
reboot ALL=(root) NOPASSWD: /usr/bin/apt-get upgrade -y --allow-downgrades -o Dpkg\:\:Options\:\:=--force-confold
# Service management. (0.163: no grant to restart the API and web units: the
# in-app panel updater that used it was removed, §154. An operator restarts
# them in the documented upgrade, as root.)
reboot ALL=(root) NOPASSWD: /usr/bin/systemctl enable fail2ban
reboot ALL=(root) NOPASSWD: /usr/bin/systemctl start fail2ban
reboot ALL=(root) NOPASSWD: /usr/bin/systemctl reload caddy
# RustDesk server upgrades from the Updates page, through a root-owned wrapper
# that downloads the official packages itself into a directory only root can
# write and checks their digests before dpkg sees them. The API user is never
# allowed to hand dpkg a file: a package's postinst runs as root.
reboot ALL=(root) NOPASSWD: /usr/local/sbin/rem0te-rustdesk-server-upgrade
reboot ALL=(root) NOPASSWD: /usr/bin/systemctl restart rustdesk-hbbs rustdesk-hbbr
# Deny writing to sudoers via the reboot user under any circumstance
reboot ALL=(root) NOPASSWD: !/usr/sbin/visudo, !/usr/bin/tee /etc/sudoers*
EOF
chmod 440 /etc/sudoers.d/reboot-remote

# The two sudo wrappers. Root-owned and not writable by the API user — the
# whole point is that the argument checks run in a file it cannot edit.
install -m 0755 -o root -g root "${REPO_DIR}/deploy/sbin/rem0te-f2b" /usr/local/sbin/rem0te-f2b
install -m 0755 -o root -g root "${REPO_DIR}/deploy/sbin/rem0te-rustdesk-server-upgrade" /usr/local/sbin/rem0te-rustdesk-server-upgrade
# The old API-writable staging directory, from installs before 0.18.22.
rm -rf /var/lib/reboot-remote/rustdesk-server
# Validate before deploying so a bad edit cannot lock the server out of sudo
if ! visudo -c -q -f /etc/sudoers.d/reboot-remote; then
  echo "sudoers file failed syntax check — refusing to leave it in place" >&2
  rm -f /etc/sudoers.d/reboot-remote
  exit 1
fi

# ─── Database migrations & seed ───────────────────────────────────────────────
step "Running database migrations…"
cd "${INSTALL_DIR}/api"
# Load env for DATABASE_URL
set -a; source "${CONFIG_DIR}/api.env"; set +a
# The migration history starts with 0000_baseline, which creates the whole
# schema. A database that already has tables was provisioned before that
# baseline existed (the original schema came from `prisma db push` and was
# never captured as a migration), so running it would fail on objects that are
# already there. Mark it applied instead — that writes a row to
# _prisma_migrations and runs nothing — and let the remaining migrations apply
# normally. Fresh databases just run the full chain.
if [ -d "${INSTALL_DIR}/api/prisma/migrations" ] && [ -n "$(ls -A "${INSTALL_DIR}/api/prisma/migrations" 2>/dev/null)" ]; then
  HAS_TABLES=$(psql "${DATABASE_URL}" -tAc \
    "SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name <> '_prisma_migrations';" 2>/dev/null || echo 0)
  BASELINED=$(psql "${DATABASE_URL}" -tAc \
    "SELECT count(*) FROM _prisma_migrations WHERE migration_name = '0000_baseline';" 2>/dev/null || echo 0)
  if [ "${HAS_TABLES:-0}" -gt 0 ] && [ "${BASELINED:-0}" -eq 0 ]; then
    info "Existing schema detected — marking 0000_baseline as applied instead of running it."
    npx prisma migrate resolve --applied 0000_baseline
  fi
  npx prisma migrate deploy
else
  npx prisma db push --skip-generate
fi
npx prisma generate

step "Seeding database…"
# Use ts-node from source repo for seed (seed.ts needs TypeScript)
cd "${REPO_DIR}/apps/api"
set -a; source "${CONFIG_DIR}/api.env"; set +a
# Pass RustDesk relay info so the default tenant gets pre-configured
export RUSTDESK_RELAY_HOST="${DOMAIN}"
export RUSTDESK_PUBLIC_KEY="${RUSTDESK_PUBLIC_KEY:-}"
npx prisma db seed
# 0.97: the first admin's password was needed once, by the seed. It is shown
# below and not kept on disk: a re-run of the seed never changes an existing
# account's password, so nothing reads it again.
sed -i '/^SEED_ADMIN_PASSWORD=/d' "${CONFIG_DIR}/api.env"
unset SEED_ADMIN_PASSWORD

# ─── Start services ───────────────────────────────────────────────────────────
step "Starting all services…"
systemctl start reboot-remote-api reboot-remote-web caddy

# Give services a moment to come up
sleep 3

# ─── Status ───────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}  Rem0te is running!${NC}"
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo -e "  URL:      ${CYAN}${SCHEME}://${DOMAIN}${NC}"
echo -e "  Email:    ${CYAN}${ADMIN_EMAIL}${NC}"
echo -e "  Password: ${CYAN}${ADMIN_PASSWORD}${NC}"
echo ""
echo -e "  ${YELLOW}Save the password now: it is shown once and is not stored. Change it after you sign in.${NC}"
echo ""
echo -e "  Next: sign in, then open ${CYAN}${SCHEME}://${DOMAIN}/setup${NC} (Administration → Guided setup)."
echo "  It checks every part of the setup and says what each step makes available."
echo ""
echo "  If this server is behind a cloud or provider firewall, open there too:"
echo "    TCP 80, 443, 21115-21119 and UDP 443, 21116. This script only configures ufw on the host."
echo ""
echo "  Service status:"
systemctl is-active reboot-remote-api  && echo -e "    API       ${GREEN}●${NC} running" || echo -e "    API       ${RED}●${NC} failed"
systemctl is-active reboot-remote-web  && echo -e "    Web       ${GREEN}●${NC} running" || echo -e "    Web       ${RED}●${NC} failed"
systemctl is-active caddy              && echo -e "    Proxy     ${GREEN}●${NC} running" || echo -e "    Proxy     ${RED}●${NC} failed"
systemctl is-active rustdesk-hbbs      && echo -e "    RustDesk  ${GREEN}●${NC} running" || echo -e "    RustDesk  ${YELLOW}●${NC} not started"
echo ""
echo -e "  Configuration: ${CONFIG_DIR}/api.env (secrets; the admin password is not in it)"
echo ""
