import { publicBranding } from '../tenants/logo-url';
import { BadRequestException, Controller, Get, Param, Query, Res, Req } from '@nestjs/common';
import { Response, Request } from 'express';
import { createHash } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { PrismaService } from '../prisma/prisma.service';
import { Public } from '../common/decorators/public.decorator';
import { RUSTDESK_FALLBACK_VERSION, rustdeskAssetSha256 } from '../common/rustdesk-release';
import { cleanDigest, POSIX_ARCHES, posixAssetName, type PosixDigests } from './posix-download';
import { buildLinuxInstaller, buildMacosInstaller } from './posix-installers';
import { LINUX_WORKER_TARGETS, MACOS_WORKER_TARGETS } from '../actions/catalog';
import { RustdeskService } from '../common/rustdesk.service';
import { UpdateRolloutService } from '../admin/update-rollout.service';
import { PublicUrlService } from '../platform/public-url.service';
import { buildLegacyWindowsScript } from './windows-script';
import { POSIX_INSTALL_TARGETS, UpdateTrustService, WINDOWS_BOOTSTRAP_TARGET } from '../update-trust/update-trust.service';
import { AgentMigrationService } from '../update-trust/agent-migration.service';
import { buildMigrationScript, buildSignedInstallScript, validPortalHost } from '../update-trust/agent-migration';
import { keyState } from '../adoption/deployment-key';
import { standardAgentMayRunCode } from '../update-trust/standard-agent';
import { RateLimit } from '../common/throttling';
import { buildWindowsMsi, MSI_CONTENT_TYPE, MSI_FILENAME, MSI_TOKEN_RE, MsiError } from './windows-msi';
import { installerBase } from './installer-base';
import { NoSignedApproval, NoStepUp, ObjectScope } from '../common/decorators/route-controls.decorator';

const INSTALLER_MAGIC = Buffer.from('REM0TE_INST_URL:');
const INSTALLER_SLOT_SIZE = 256;

// Strict allowlists for values interpolated into generated shell / PowerShell scripts.
// A hostile or corrupted platform setting must never be able to break out of a quoted
// string and inject arbitrary shell commands into the customer-run installer.
const HOSTNAME_RE = /^[a-zA-Z0-9._-]{1,253}$/;
const BASE64_RE = /^[A-Za-z0-9+/]{16,512}={0,2}$/;
const HEX_TOKEN_RE = /^[A-Fa-f0-9]{16,128}$/;
const VERSION_RE = /^[a-zA-Z0-9._+-]{1,32}$/;

// What a legacy agent's heartbeat gets from windows.ps1 in signed_only mode
// when portal-mediated migration is off. It runs as SYSTEM and does nothing.
// Exported (0.236, §231) so scripts/powershell-runtime-files.mjs can hand it,
// and STANDARD_INSTALL_CLOSED below, to PSScriptAnalyzer.
export const SIGNED_ONLY_REFUSAL = `# Rem0te: this portal installs and updates only through the signed agent.
# Migrate this machine with rem0te-agent.exe (docs/update-signing.md), or
# download the installer from the portal again.
Write-Output 'Refused: signed-only update policy. Nothing was changed.'
exit 1
`;

// 0.208 (§202, sec.legacy-enrollment-closed): what windows.ps1 serves where
// it used to serve the standard (legacy) installer — a server that publishes
// no signed agent. No new computer gets the standard agent: it cannot verify
// anything the portal sends, and since 0.202 (§194) it would be read-only
// from its first heartbeat with no signed agent to migrate to. There is no
// override; the test switch (legacyCodeForTests) is the one exception, and it
// is honoured only under NODE_ENV=test. Runs nothing.
export const STANDARD_INSTALL_CLOSED = `# Rem0te: this portal no longer installs the standard (legacy) agent.
# New Windows computers get the signed agent, and this server does not publish
# one yet. Set up signed releases on the server (docs/update-signing.md), then
# make a new install link from Add device.
Write-Output 'Refused: new standard-agent installs are closed (STANDARD_INSTALL_CLOSED). Nothing was changed.'
exit 1
`;

// The one-time migration script (buildMigrationScript) lives in
// update-trust/agent-migration.ts, shared with the per-computer migration (0.34).

function safeHost(host: string | null): string {
  if (!host) return '';
  if (!HOSTNAME_RE.test(host)) throw new BadRequestException('Server relay host is not a valid hostname');
  return host;
}
function safeKey(key: string | null): string {
  if (!key) return '';
  if (!BASE64_RE.test(key)) throw new BadRequestException('Server public key is not a valid base64 value');
  return key;
}
function safeToken(token: string | undefined): string {
  if (!token) return '';
  if (!HEX_TOKEN_RE.test(token)) throw new BadRequestException('Enrollment token is not a valid hex value');
  return token;
}
function safeVersion(version: string): string {
  if (!VERSION_RE.test(version)) return RUSTDESK_FALLBACK_VERSION;
  return version;
}

@NoStepUp()
@NoSignedApproval()
@ObjectScope('none')
@Controller('public')
export class PublicController {
  private readonly projectRoot = process.env.PROJECT_ROOT ?? path.join(process.cwd(), '..', '..');
  private readonly versionFile =
    process.env.VERSION_FILE ?? path.join(this.projectRoot, 'version.json');

  /**
   * The platform version to bake into a generated installer.
   *
   * Read per request rather than cached at construction: an in-app update
   * rewrites version.json and restarts the units, but a cache here would also
   * have to survive someone editing that file by hand, and a file read on an
   * installer download is free next to the ~40 MB the endpoint is about to
   * pull. `safeVersion`'s allowlist applies — this value is interpolated into
   * a PowerShell string literal.
   */
  private agentVersion(): string {
    try {
      const v = JSON.parse(fs.readFileSync(this.versionFile, 'utf8')) as { version?: string };
      return v.version && VERSION_RE.test(v.version) ? v.version : 'unknown';
    } catch {
      return 'unknown';
    }
  }

  constructor(
    private readonly prisma: PrismaService,
    private readonly rustdesk: RustdeskService,
    private readonly rollouts: UpdateRolloutService,
    private readonly urls: PublicUrlService,
    private readonly updateTrust: UpdateTrustService,
    private readonly agentMigration: AgentMigrationService,
  ) {}

  // ── Helpers ──────────────────────────────────────────────────────────────

  private async getSettings() {
    const settings = await this.prisma.tenantSettings.findFirst({
      select: {
        rustdeskRelayHost: true,
        rustdeskRelayPort: true,
        rustdeskPublicKey: true,
        showDownloadPage: true,
      },
      orderBy: { createdAt: 'asc' },
    });
    return settings;
  }

  // 0.199 (§193): the logo only if it is an upload to this server.
  private async getBranding() {
    return publicBranding(await this.prisma.tenantBranding.findFirst({
      select: {
        portalTitle: true,
        logoUrl: true,
        accentColor: true,
        supportEmail: true,
        supportPhone: true,
        footerText: true,
      },
      orderBy: { createdAt: 'asc' },
    }));
  }

  private buildConfigString(host: string, key: string | null): string {
    return Buffer.from(JSON.stringify({ host, relay: host, key: key ?? '', api: '' })).toString('base64');
  }


  // ── Public config ─────────────────────────────────────────────────────────

  @Get('rustdesk-config')
  @Public()
  async getRustdeskConfig() {
    const [settings, branding] = await Promise.all([this.getSettings(), this.getBranding()]);
    const host = settings?.rustdeskRelayHost ?? null;
    const key = settings?.rustdeskPublicKey ?? null;
    const port = settings?.rustdeskRelayPort ?? null;
    const configString = host ? this.buildConfigString(host, key) : null;

    return {
      success: true,
      data: {
        relayHost: host,
        relayPort: port,
        publicKey: key,
        configString,
        configured: !!host,
        showDownloadPage: settings?.showDownloadPage ?? true,
        branding: branding ?? null,
      },
    };
  }

  // ── Install scripts ───────────────────────────────────────────────────────

  /**
   * Dynamically generated installer scripts.
   * GET /public/install/windows.ps1
   * GET /public/install/linux.sh
   * GET /public/install/macos.sh
   * No auth required — safe because they only embed public server settings.
   */
  // Cleaner managed-install URL: /api/v1/public/install/win/<opaque-token>
  // The token is in the path so it doesn't appear in query-string logs / Referer
  // headers, and the URL fits the pattern the Add-Computer UI hands out.
  @Get('install/win/:token')
  @Public()
  async getWindowsInstallScript(
    @Param('token') token: string,
    @Res() res: Response,
    @Req() req: Request,
  ) {
    return this.getInstallScript('windows.ps1', token, res, req);
  }
  @Get('install/linux/:token')
  @Public()
  async getLinuxInstallScript(
    @Param('token') token: string,
    @Res() res: Response,
    @Req() req: Request,
  ) {
    return this.getInstallScript('linux.sh', token, res, req);
  }
  @Get('install/mac/:token')
  @Public()
  async getMacInstallScript(
    @Param('token') token: string,
    @Res() res: Response,
    @Req() req: Request,
  ) {
    return this.getInstallScript('macos.sh', token, res, req);
  }

  /**
   * Parameters for the signed installer (0.24): data, never code. The signed
   * agent fetches these, validates every field, and passes them to the signed
   * `windows/install.ps1` in a file. The relay host and key here are used on
   * first install only; an installed agent keeps the relay it pinned.
   *
   * The RustDesk version is the platform pin or latest — or, for a staged
   * rollout job, exactly that job's version — and only ever a version the
   * release signer published: the agent refuses anything else anyway.
   */
  @Get('install/windows-params.json')
  @Public()
  async windowsParams(@Query('updateNonce') updateNonce: string | undefined, @Res() res: Response) {
    const settings = await this.getSettings();
    const host = settings?.rustdeskRelayHost ?? null;
    const key = settings?.rustdeskPublicKey ?? null;
    if (!host || !key || !HOSTNAME_RE.test(host) || !BASE64_RE.test(key)) {
      res.status(503).json({ success: false, code: 'RELAY_NOT_CONFIGURED', message: 'The relay host and key are not configured.' });
      return;
    }
    const signed = this.updateTrust.signedRustdeskVersions();
    let version = await this.rustdesk.pinnedOrLatestVersion();
    let nonce = '';
    if (updateNonce && /^[A-Za-z0-9_-]{16,64}$/.test(updateNonce)) {
      const job = await this.rollouts.installerFetched(updateNonce);
      if (job) {
        nonce = updateNonce;
        if (job.component === 'RUSTDESK') version = job.version;
      }
    }
    if (!nonce && !signed.includes(version) && signed.length) version = signed[0];
    res.setHeader('Cache-Control', 'no-store');
    res.json({ success: true, data: { schema: 'rem0te-install-params/1', host, key, rustdeskVersion: version, ...(nonce ? { updateNonce: nonce } : {}) } });
  }

  // ── The verified Linux and macOS install (0.204, sec.posix-install-trust, §197) ──

  /**
   * GET /public/install/posix/bootstrap.sh — the verifying bootstrap, as the
   * signed target `posix/bootstrap.sh` holds it. The operator's command pins
   * this file's SHA-256 too, so a portal serving other bytes is refused by
   * the command itself, before anything runs. 404 until a release that
   * includes it is published.
   */
  @Get('install/posix/bootstrap.sh')
  @Public()
  async posixBootstrap(@Res() res: Response) {
    const t = this.updateTrust.targetFile(POSIX_INSTALL_TARGETS.bootstrap);
    if (!t) { res.status(404).json({ success: false, code: 'POSIX_VERIFIED_NOT_PUBLISHED', message: 'This server has not published the verified Linux and macOS installer.' }); return; }
    const bytes = await fs.promises.readFile(t.path);
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="rem0te-install-verified.sh"');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Content-SHA256', t.sha256);
    res.send(bytes);
  }

  /**
   * GET /public/install/windows/bootstrap.ps1 (0.209, §204,
   * sec.windows-install-pinned-bootstrap) — the verifying Windows bootstrap,
   * as the signed target `windows/bootstrap.ps1` holds it. The console's
   * command pins this file's SHA-256 and runs it only if the bytes match, so
   * a portal serving other bytes is refused before anything runs; the
   * bootstrap then checks the signed agent from the pinned root. 404 until a
   * release that includes it is published. Before install/:platform.
   */
  @Get('install/windows/bootstrap.ps1')
  @Public()
  async windowsBootstrap(@Res() res: Response) {
    const t = this.updateTrust.targetFile(WINDOWS_BOOTSTRAP_TARGET);
    if (!t) { res.status(404).json({ success: false, code: 'WINDOWS_VERIFIED_NOT_PUBLISHED', message: 'This server has not published the verified Windows installer.' }); return; }
    const bytes = await fs.promises.readFile(t.path);
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', 'attachment; filename="rem0te-install-verified.ps1"');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Content-SHA256', t.sha256);
    res.send(bytes);
  }

  /**
   * GET /public/install/posix/params/linux|macos — data for the signed
   * installer, never code: the RustDesk version (the platform pin, else the
   * latest) and GitHub's published SHA-256 for each architecture's package.
   *
   * 0.212 (§207, sec.posix-rustdesk-signed-digest): only the bootstraps of
   * 0.204–0.211 read this. Since 0.212 the bootstrap takes the version and
   * digests from the signed posix/rustdesk.txt and never asks here, so a
   * portal cannot choose an older genuine RustDesk. Kept so a server whose
   * published release is still an older one keeps installing; that
   * release's bootstrap is the one the console's command pins.
   * The bootstrap and the signed installer each check every line against a
   * closed pattern; the package itself is fetched from github.com and must
   * match. The relay host and key are not here: they are in the operator's
   * command, so a portal that is not the real one cannot point RustDesk at
   * another relay.
   */
  @Get('install/posix/params/:platform')
  @Public()
  async posixParams(@Param('platform') platform: string, @Res() res: Response) {
    if (platform !== 'linux' && platform !== 'macos') { res.status(404).json({ success: false, message: 'Unknown platform' }); return; }
    const version = await this.rustdesk.pinnedOrLatestVersion();
    if (!/^\d{1,6}\.\d{1,6}\.\d{1,6}$/.test(version)) {
      res.status(503).json({ success: false, code: 'RUSTDESK_VERSION_UNKNOWN', message: 'The RustDesk version to install is not known.' });
      return;
    }
    const d = await this.posixDigests(platform, version);
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.send(`RUSTDESK_VERSION=${version}\nRD_SHA_x86_64=${cleanDigest(d.x86_64)}\nRD_SHA_aarch64=${cleanDigest(d.aarch64)}\n`);
  }

  /**
   * GET /public/install/posix/info — what Add device and Deploy agents show
   * for Linux and macOS: whether the verified command can be offered, the two
   * values it pins (the root's and the bootstrap's SHA-256), the relay host
   * and key it passes, and whether the unverified one-liner is still offered.
   * In signed_only with the verified installer published it is not: the
   * console offers only the command that checks signatures. Everything here
   * is public already (rustdesk-config, the signed repository).
   */
  @Get('install/posix/info')
  @Public()
  async posixInfo() {
    const v = this.updateTrust.posixInstall();
    const settings = await this.getSettings();
    const host = settings?.rustdeskRelayHost ?? null;
    const key = settings?.rustdeskPublicKey ?? null;
    const relayOk = !!host && !!key && HOSTNAME_RE.test(host) && BASE64_RE.test(key);
    const trust = await this.updateTrust.mode();
    const verified = v.available && relayOk;
    return {
      success: true,
      data: {
        verified,
        legacyOffered: !(verified && trust.mode === 'signed_only'),
        // 0.208 (§202): whether Windows can be installed at all. New Windows
        // computers get only the signed agent; without one published, Add
        // device says so instead of showing a command that is refused.
        windowsSignedAgent: !!this.updateTrust.agentTarget(),
        // 0.209 (§204): the verified Windows command — the same root pin, its
        // own bootstrap pin. In signed_only with it published, it is the only
        // Windows install the console offers (no irm | iex, .exe or .msi,
        // each of which trusts this portal's address and TLS).
        windowsVerified: v.windowsAvailable,
        windowsBootstrapSha256: v.windowsBootstrap?.sha256 ?? null,
        windowsLegacyOffered: !(v.windowsAvailable && trust.mode === 'signed_only'),
        // 0.217 (§212): the published bootstrap takes -RelayHost/-RelayKey,
        // so the command passes the relay below and the agent pins it rather
        // than the relay windows-params.json names.
        windowsRelayPin: v.windowsRelayPin,
        rootSha256: v.rootSha256,
        bootstrapSha256: v.bootstrap?.sha256 ?? null,
        release: v.bootstrap?.version ?? null,
        platforms: { linux: !!v.linux, macos: !!v.macos },
        // 0.212 (§207): the RustDesk version the signed release names for the
        // verified install (it reads posix/rustdesk.txt, never params below).
        rustdeskVersion: v.rustdeskVersion,
        relayHost: relayOk ? host : null,
        relayKey: relayOk ? key : null,
      },
    };
  }

  /** GET /public/install/rem0te-tray.exe — the bytes whose SHA-256 the served script pins. Before install/:platform, which would match it. */
  @Get('install/rem0te-tray.exe')
  @Public()
  async trayDownload(@Res() res: Response) {
    const t = this.trayExe();
    if (!t) { res.status(404).json({ success: false, message: 'This portal has no tray build.' }); return; }
    const bytes = await fs.promises.readFile(t.path);
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', 'attachment; filename="rem0te-tray.exe"');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-SHA256', t.sha256);
    res.send(bytes);
  }

  /**
   * GET /public/install/windows.msi[?token=…] (0.65) — the Windows Installer
   * package (./windows-msi.ts). Before install/:platform, which would match it.
   *
   * The same token rules as windows.exe: a usable claim token or deployment
   * key, read and never consumed (the computer's claim consumes it). Unlike
   * the .exe, a token that is not usable is refused rather than dropped: a
   * package missing the token it was asked for would only fail at msiexec.
   * Without a token it is the generic package, which needs TOKEN= at install.
   * The order: the token's charset (before anything else), then the token,
   * then the signed agent, then the address; only then is anything spawned.
   */
  @Get('install/windows.msi')
  @Public()
  @RateLimit(20)
  async windowsMsi(@Query('token') token: string | undefined, @Req() req: Request, @Res() res: Response) {
    const refuse = (status: number, code: string, message: string) => {
      res.setHeader('Cache-Control', 'no-store');
      res.status(status).json({ success: false, code, message });
    };
    if (token !== undefined && (typeof token !== 'string' || !MSI_TOKEN_RE.test(token))) {
      refuse(400, 'MSI_TOKEN_INVALID', 'The enrolment token is not a valid hex value.');
      return;
    }
    if (token !== undefined && !(await this.usableToken(token))) {
      refuse(400, 'ENROLLMENT_TOKEN_UNUSABLE', 'This enrolment link has been used, has expired or was revoked. Make a new one.');
      return;
    }
    // Only the signed agent takes a token on its command line (`install
    // --token`); the legacy bootstrap reads one only from its patched slot.
    const agentT = this.updateTrust.agentTarget();
    if (!agentT) {
      refuse(503, 'MSI_NEEDS_SIGNED_AGENT', 'The .msi installs the signed agent, and this server does not publish one yet. Use the .exe.');
      return;
    }
    const apiUrl = this.installerApiBase(req);
    let portalHost: string | null;
    try { portalHost = apiUrl ? new URL(apiUrl).host : null; } catch { portalHost = null; }
    if (!portalHost) {
      refuse(400, 'MSI_BAD_INPUT', 'Invalid host');
      return;
    }
    try {
      const msi = await buildWindowsMsi({ agentPath: agentT.path, portalHost, version: this.agentVersion(), token });
      res.setHeader('Content-Type', MSI_CONTENT_TYPE);
      res.setHeader('Content-Disposition', `attachment; filename="${MSI_FILENAME}"`);
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.send(msi);
    } catch (e) {
      if (e instanceof MsiError) {
        const status = e.code === 'MSI_TOKEN_INVALID' || e.code === 'MSI_BAD_INPUT' ? 400 : 503;
        refuse(status, e.code, e.message);
        return;
      }
      refuse(503, 'MSI_BUILD_FAILED', 'The .msi could not be built.');
    }
  }

  @Get('install/:platform')
  @Public()
  async getInstallScript(
    @Param('platform') platform: string,
    @Query('token') enrollToken: string | undefined,
    @Res() res: Response,
    @Req() req: Request,
    @Query('updateNonce') updateNonce?: string,
  ) {
    const settings = await this.getSettings();
    const host = settings?.rustdeskRelayHost ?? null;
    const key = settings?.rustdeskPublicKey ?? null;
    // The platform pin if one is set, else the latest release — and for an
    // installer fetched for a rollout job, exactly that rollout's approved
    // version and digest. The nonce is the only input that can change the
    // version, and it names one live dispatch; an unknown nonce changes
    // nothing. The version is never taken from the query string.
    let version = await this.rustdesk.pinnedOrLatestVersion();
    let pinnedSha: string | null | undefined;
    let jobNonce: string | null = null;
    if (platform === 'windows.ps1' && updateNonce) {
      const job = await this.rollouts.installerFetched(updateNonce);
      if (job) {
        jobNonce = updateNonce;
        if (job.component === 'RUSTDESK') { version = job.version; pinnedSha = job.sha256; }
      }
    }

    // Validate enrollment token if provided — look up by SHA-256 hash
    const validatedToken = enrollToken && (await this.usableToken(enrollToken)) ? enrollToken : undefined;

    let script: string;
    let contentType: string;
    let filename: string;

    if (platform === 'windows.ps1') {
      // One computer's migration to the signed agent (0.34): the heartbeat
      // handed exactly that computer this nonce. Its script is the same one
      // the mode below serves, pinned to the served signed agent's digest; a
      // nonce that is not an open migration changes nothing.
      if (updateNonce && !jobNonce) {
        const mig = await this.agentMigration.scriptForNonce(updateNonce);
        if (mig !== null) {
          res.setHeader('Content-Type', 'text/plain; charset=utf-8');
          res.setHeader('Content-Disposition', 'inline; filename="install-rustdesk.ps1"');
          res.setHeader('Cache-Control', 'no-store');
          res.send(mig);
          return;
        }
      }
      // A new computer from Add device (0.39): a valid, unclaimed enrolment
      // token and a published signed agent install the full agent directly.
      // Only with a token: the heartbeat's reinstall of an existing standard
      // agent carries none, and moving those is the migration's job (canary
      // first), not this route's.
      if (validatedToken && !jobNonce) {
        const agentT = this.updateTrust.agentTarget();
        const portalHost = this.portalHostFor(req, host);
        if (agentT && portalHost) {
          res.setHeader('Content-Type', 'text/plain; charset=utf-8');
          res.setHeader('Content-Disposition', 'inline; filename="install-rem0te.ps1"');
          res.setHeader('Cache-Control', 'no-store');
          res.send(buildSignedInstallScript(portalHost, agentT.sha256, validatedToken));
          return;
        }
      }
      // Containment (0.24). This route is what every legacy agent's heartbeat
      // pipes into a SYSTEM PowerShell. In signed_only it serves no installer:
      // either the one-time migration to the signed agent (when an operator
      // has allowed portal-mediated migration) or a refusal.
      const trustMode = await this.updateTrust.mode();
      if (trustMode.mode === 'signed_only') {
        const agentT = this.updateTrust.agentTarget();
        const portalHost = this.portalHostFor(req, host);
        script = trustMode.legacyPortalMigration && agentT && portalHost
          ? buildMigrationScript(portalHost, agentT.sha256)
          : SIGNED_ONLY_REFUSAL;
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.setHeader('Content-Disposition', 'inline; filename="install-rustdesk.ps1"');
        res.setHeader('Cache-Control', 'no-store');
        res.send(script);
        return;
      }
      // 0.208 (§202): the standard installer is served only where a standard
      // agent may run portal code, which is never outside the test switch
      // (standard-agent.ts). A server with no signed repository used to serve
      // it to every new enrolment, tokenless or not.
      if (!standardAgentMayRunCode(await this.updateTrust.gateForHeartbeat('legacy'))) {
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.setHeader('Content-Disposition', 'inline; filename="install-rustdesk.ps1"');
        res.setHeader('Cache-Control', 'no-store');
        res.send(STANDARD_INSTALL_CLOSED);
        return;
      }
      const sha = pinnedSha !== undefined ? pinnedSha : await rustdeskAssetSha256(version, `rustdesk-${version}-x86_64.exe`);
      script = this.buildWindowsScript(version, host, key, validatedToken, sha, jobNonce);
      contentType = 'text/plain; charset=utf-8';
      filename = 'install-rustdesk.ps1';
    } else if (platform === 'linux.sh') {
      script = buildLinuxInstaller(this.agentVersion(), {
        mode: 'embedded', server: host, version: safeVersion(version), host: safeHost(host), key: safeKey(key), token: safeToken(validatedToken),
        digests: await this.posixDigests('linux', version),
        // 0.256 (§258): the signed Linux worker's digests, as the mirrored signed targets give them (--worker).
        worker: {
          amd64: this.updateTrust.targetFile(LINUX_WORKER_TARGETS.amd64)?.sha256 ?? null,
          arm64: this.updateTrust.targetFile(LINUX_WORKER_TARGETS.arm64)?.sha256 ?? null,
        },
      });
      contentType = 'text/plain; charset=utf-8';
      filename = 'install-rustdesk.sh';
    } else if (platform === 'macos.sh') {
      script = buildMacosInstaller(this.agentVersion(), {
        mode: 'embedded', server: host, version: safeVersion(version), host: safeHost(host), key: safeKey(key), token: safeToken(validatedToken),
        digests: await this.posixDigests('macos', version),
        // 0.310 (macos.management-worker): the signed macOS worker's digests (--worker).
        worker: {
          amd64: this.updateTrust.targetFile(MACOS_WORKER_TARGETS.amd64)?.sha256 ?? null,
          arm64: this.updateTrust.targetFile(MACOS_WORKER_TARGETS.arm64)?.sha256 ?? null,
        },
      });
      contentType = 'text/plain; charset=utf-8';
      filename = 'install-rustdesk-macos.sh';
    } else if (platform === 'windows.exe') {
      // Prefer the configured public address (setting, then PUBLIC_API_URL) over
      // spoofable request headers. Falling back to headers only if neither is set. The URL is embedded inside the
      // installer and controls where the customer's machine fetches the PowerShell
      // script from, so header trust is a supply-chain risk.
      const apiUrl = this.installerApiBase(req);
      if (!apiUrl) {
        res.status(400).json({ success: false, message: 'Invalid host' });
        return;
      }
      const tokenSuffix = validatedToken ? `?token=${encodeURIComponent(validatedToken)}` : '';
      const psUrl = `${apiUrl}/api/v1/public/install/windows.ps1${tokenSuffix}`;
      await this.serveWindowsExe(psUrl, res);
      return;
    } else {
      res.status(404).json({ success: false, message: 'Unknown platform' });
      return;
    }

    res.setHeader('Content-Type', contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.send(script);
  }

  /**
   * Whether a token may install: an unclaimed, unexpired claim token, or (0.57)
   * a usable deployment key, which installs exactly as a claim token does (the
   * claim decides where the computer lands). Looked up by SHA-256; reads only.
   */
  /**
   * 0.189 (§179): GitHub's published SHA-256 for each architecture's RustDesk
   * package, written into the Linux and macOS installers (posix-download.ts).
   * Null for one GitHub could not give; that installer then stops before
   * installing.
   */
  private async posixDigests(platform: 'linux' | 'macos', version: string): Promise<PosixDigests> {
    const v = safeVersion(version);
    const [x, a] = await Promise.all(POSIX_ARCHES.map((arch) => rustdeskAssetSha256(v, posixAssetName(platform, v, arch))));
    return { x86_64: x, aarch64: a };
  }

  private async usableToken(token: string): Promise<boolean> {
    const tokenHash = createHash('sha256').update(token).digest('hex');
    const tokenRecord = await this.prisma.deviceClaimToken.findUnique({ where: { token: tokenHash } });
    if (tokenRecord) return !tokenRecord.claimedAt && tokenRecord.expiresAt >= new Date();
    const key = await this.prisma.deploymentKey.findUnique({
      where: { keyHash: tokenHash }, select: { revokedAt: true, expiresAt: true, useCount: true, maxUses: true },
    });
    return !!key && keyState(key) === 'usable';
  }

  /**
   * The API base a downloaded Windows installer names (the .exe's slot, the
   * .msi's portal). The configured public address (setting, then
   * PUBLIC_API_URL) over spoofable request headers, falling back to headers
   * only if neither is set: it decides where the customer's machine fetches
   * its installer from, so header trust is a supply-chain risk. https only
   * outside development: on the legacy path this URL is piped into an
   * elevated PowerShell, so plaintext would be a root shell for anyone on the
   * path; the installers refuse a non-https address as well. Null for a
   * request host outside the hostname charset.
   */
  private installerApiBase(req: Request): string | null {
    // 0.185 (§175): both matched whole (installer-base.ts), never by prefix.
    return installerBase(this.urls.apiConfigured(), req.headers as Parameters<typeof installerBase>[1], process.env.NODE_ENV === 'production');
  }

  // ── Script templates ──────────────────────────────────────────────────────

  // The template lives in ./windows-script.ts, shared with the signed build
  // (`windows/install.ps1`) so the two variants cannot drift apart.
  private buildWindowsScript(
    version: string, host: string | null, key: string | null, enrollToken?: string, clientSha256?: string | null,
    updateNonce?: string | null,
  ): string {
    // Validated here first so a bad setting is a 400, not a 500.
    safeHost(host); safeKey(key); safeToken(enrollToken);
    return buildLegacyWindowsScript({
      version: safeVersion(version), host, key, enrollToken, clientSha256, updateNonce,
      agentVersion: this.agentVersion(), fallbackVersion: RUSTDESK_FALLBACK_VERSION,
      traySha256: this.trayExe()?.sha256 ?? null,
    });
  }

  /**
   * The tray (0.36) the standard agent's installer downloads: the signed
   * release's windows/rem0te-tray.exe when the repository has one (the same
   * bytes the signed agent verifies), else dist/rem0te-tray.exe. The script
   * pins the SHA-256 computed here, so what the installer accepts is exactly
   * what this route serves. Hashed once per file version.
   */
  private trayCache: { path: string; mtimeMs: number; size: number; sha256: string } | null = null;
  private trayExe(): { path: string; sha256: string } | null {
    const p = this.updateTrust.trayTarget()?.path ?? path.join(this.projectRoot, 'dist', 'rem0te-tray.exe');
    // 0.191 (code scanning #157, js/file-system-race): one open file is
    // checked and hashed, so the bytes hashed are the bytes whose type and
    // size were checked, whatever replaces the path meanwhile.
    let fd: number | null = null;
    try {
      fd = fs.openSync(p, 'r');
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.size === 0 || st.size > 64 * 1024 * 1024) return null;
      if (this.trayCache && this.trayCache.path === p && this.trayCache.mtimeMs === st.mtimeMs && this.trayCache.size === st.size) return this.trayCache;
      const sha256 = createHash('sha256').update(fs.readFileSync(fd)).digest('hex');
      this.trayCache = { path: p, mtimeMs: st.mtimeMs, size: st.size, sha256 };
      return this.trayCache;
    } catch {
      return null;
    } finally {
      if (fd !== null) fs.closeSync(fd);
    }
  }


  // Which address a migration script tells the agent to use: the configured
  // public address when there is one, otherwise the relay host (which is what
  // the legacy heartbeat already talks to). Never a request header.
  private portalHostFor(_req: Request, relayHost: string | null): string | null {
    const configured = this.urls.apiConfigured();
    if (configured) {
      try {
        const u = new URL(configured);
        if (u.protocol === 'https:' && validPortalHost(u.host)) return u.host;
      } catch { /* fall through */ }
    }
    return relayHost && HOSTNAME_RE.test(relayHost) ? relayHost : null;
  }

  private async serveWindowsExe(psUrl: string, res: Response): Promise<void> {
    // The download is the signed agent binary itself (the same bytes as
    // target windows/rem0te-agent.exe, slot aside), which verifies
    // everything it installs. 0.193 (daily audit 2026-12-12, item 3): there
    // is no other .exe. The unsigned bootstrap stub that used to be served
    // from dist/ when no signed agent was published was a committed binary
    // built with go1.26.10 (GO-2026-6859) that only ran `irm | iex` of this
    // portal's script; without a signed agent the PowerShell command does
    // the same, in the open, and says so.
    const agentT = this.updateTrust.agentTarget();
    if (!agentT) {
      res.setHeader('Cache-Control', 'no-store');
      res.status(503).json({ success: false, code: 'WINDOWS_EXE_NEEDS_SIGNED_AGENT', message: 'The Windows .exe is the signed agent, and this server does not publish one. Set up signed releases (docs/update-signing.md), or use the PowerShell command.' });
      return;
    }
    const exePath = agentT.path;
    let binary: Buffer;
    try {
      binary = await fs.promises.readFile(exePath);
    } catch {
      res.status(503).json({ success: false, message: 'Windows installer binary not available' });
      return;
    }

    const idx = binary.indexOf(INSTALLER_MAGIC);
    if (idx === -1) {
      res.status(500).json({ success: false, message: 'Installer binary is corrupt (magic not found)' });
      return;
    }

    // Patch: zero the URL field then write the new URL (null-terminated)
    const patched = Buffer.from(binary);
    const urlStart = idx + INSTALLER_MAGIC.length;
    const urlEnd = idx + INSTALLER_SLOT_SIZE;
    patched.fill(0, urlStart, urlEnd);
    const urlBytes = Buffer.from(psUrl, 'utf8');
    urlBytes.copy(patched, urlStart, 0, Math.min(urlBytes.length, urlEnd - urlStart - 1));

    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', 'attachment; filename="install-reboot-remote.exe"');
    res.setHeader('Cache-Control', 'no-store');
    res.send(patched);
  }
}
