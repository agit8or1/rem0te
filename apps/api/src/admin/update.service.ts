import { Injectable, Logger, NotFoundException, BadGatewayException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import * as https from 'https';
import * as fs from 'fs';
import * as path from 'path';
import { spawn } from 'child_process';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { HostRunner } from './host-security/host-runner';
import { cleanVersion, parseInstallRecord, releaseChannel, type ChannelView, type InstallRecord } from './release-channel';
import { latestRustdeskVersion } from '../common/rustdesk-release';
import { compareVersions } from '../common/agent-contract';
import { readOnlyAgentOs } from '../common/platform';
import { NOT_DELIVERED_STANDARD, NOT_DELIVERED_STANDARD_TEXT } from '../update-trust/standard-agent';
import { connectivityOf } from '../common/connectivity';

/** Root-owned; see deploy/sbin/rem0te-rustdesk-server-upgrade. */

interface RustdeskServerAsset { name: string; url: string; sha256: string }
interface RustdeskServerRelease { version: string; assets: RustdeskServerAsset[] }

/** What the update check answers (0.163): read-only, and never "up to date" unless it is. */
export interface UpdateCheck {
  currentVersion: string;
  latestVersion: string | null;
  hasUpdate: boolean;
  releaseUrl: string | null;
  releaseNotes: string | null;
  publishedAt: string | null;
  channel: ChannelView;
}

interface GithubLatest { version: string | null; url: string | null; notes: string | null; publishedAt: string | null }

@Injectable()
export class UpdateService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly trust: UpdateTrustService,
    private readonly host: HostRunner,
  ) {}

  private readonly logger = new Logger(UpdateService.name);
  private readonly repoOwner = 'agit8or1';
  private readonly repoName = 'rem0te';
  private readonly versionFile = process.env.VERSION_FILE ?? path.join(process.cwd(), '..', '..', 'version.json');
  private readonly projectRoot = process.env.PROJECT_ROOT ?? path.join(process.cwd(), '..', '..');


  getCurrentVersion(): string {
    try {
      const v = JSON.parse(fs.readFileSync(this.versionFile, 'utf8'));
      return v.version ?? '0.1.0';
    } catch {
      return '0.1.0';
    }
  }

  /**
   * The running build, for display.
   *
   * Separate from `getVersion`'s payload on the controller because that one
   * also reports whether an update is available and whether the in-app updater
   * is armed — operator information, Platform Admin only. The version string
   * and its codename are just what everyone is looking at, and every person
   * signed in needs them to report a problem usefully.
   */
  getVersionInfo(): { version: string; codename: string | null; releaseDate: string | null; channel: string } {
    try {
      const v = JSON.parse(fs.readFileSync(this.versionFile, 'utf8'));
      return {
        version: v.version ?? '0.1.0',
        codename: v.codename ?? null,
        releaseDate: v.releaseDate ?? null,
        channel: process.env.RELEASE_CHANNEL ?? v.channel ?? 'stable',
      };
    } catch {
      return { version: '0.1.0', codename: null, releaseDate: null, channel: 'stable' };
    }
  }

  /**
   * GitHub's latest published release, best effort, 8 s. Null fields when it
   * could not be read: an unread GitHub is "unknown", never "no update".
   */
  private githubLatest(): Promise<GithubLatest> {
    const none: GithubLatest = { version: null, url: null, notes: null, publishedAt: null };
    return new Promise((resolve) => {
      const req = https.get(
        `https://api.github.com/repos/${this.repoOwner}/${this.repoName}/releases/latest`,
        { headers: { 'User-Agent': 'rem0te-update-check', Accept: 'application/vnd.github.v3+json' } },
        (res) => {
          let data = '';
          res.on('data', (c) => { if (data.length < 1_000_000) data += c; });
          res.on('end', () => {
            try {
              if (res.statusCode !== 200) return resolve(none);
              const json = JSON.parse(data) as Record<string, unknown>;
              resolve({
                version: cleanVersion(json.tag_name),
                url: typeof json.html_url === 'string' ? json.html_url : null,
                notes: typeof json.body === 'string' ? json.body : null,
                publishedAt: typeof json.published_at === 'string' ? json.published_at : null,
              });
            } catch {
              resolve(none);
            }
          });
        },
      );
      req.on('error', () => resolve(none));
      req.setTimeout(8000, () => { req.destroy(); resolve(none); });
    });
  }

  /**
   * The update check (0.163, §154): read-only. It compares version.json with
   * the newest of GitHub's latest release and the release label the isolated
   * signing process recorded on the published agent (read through
   * UpdateTrustService, which writes nothing), and says when GitHub is behind
   * the code instead of calling that "up to date". It applies nothing.
   */
  async checkForUpdate(): Promise<UpdateCheck> {
    const current = this.getCurrentVersion();
    const gh = await this.githubLatest();
    const channel = releaseChannel({ panel: current, github: gh.version, signed: this.trust.servedAgent()?.version ?? null });
    const fromGithub = channel.latestSource === 'github';
    return {
      currentVersion: current,
      latestVersion: channel.latest,
      hasUpdate: channel.hasUpdate,
      releaseUrl: fromGithub ? gh.url : null,
      releaseNotes: fromGithub ? gh.notes : null,
      publishedAt: fromGithub ? gh.publishedAt : null,
      channel,
    };
  }

  /**
   * Panel, installer and agent versions, separately (0.163). Each is read
   * from its own source and none is inferred from another:
   *
   * - panel: version.json, as shipped with the build;
   * - installer: what deploy/scripts/install.sh recorded the last time it ran
   *   (install-record.json beside version.json; absent before 0.163, or on a
   *   server only ever upgraded by hand), and the signed Windows installer
   *   target's digest;
   * - agent: the release label and digest the isolated signing process
   *   published, read through UpdateTrustService.
   */
  versions() {
    const panel = this.getVersionInfo();
    let installer: InstallRecord | null = null;
    try {
      const raw = fs.readFileSync(path.join(path.dirname(this.versionFile), 'install-record.json'), 'utf8');
      if (raw.length <= 4096) installer = parseInstallRecord(JSON.parse(raw));
    } catch { /* not recorded */ }
    const configured = this.trust.isConfigured();
    const agent = configured ? this.trust.servedAgent() : null;
    const windowsInstaller = configured ? this.trust.targetFile('windows/install.ps1') : null;
    return {
      panel: { ...panel, commit: process.env.BUILD_COMMIT ?? null },
      installer: {
        server: installer,
        windows: windowsInstaller ? { sha256: windowsInstaller.sha256, publishedWith: agent?.version ?? null } : null,
      },
      agent: { signedRepository: configured, version: agent?.version ?? null, sha256: agent?.sha256 ?? null },
    };
  }

  /**
   * Release history.
   *
   * The shipped CHANGELOG.md is the authority — it is complete, it travels with
   * the release, and it works with no network. GitHub Releases are only used to
   * enrich entries with a real publish date, and only when reachable.
   *
   * Reading it from GitHub alone used to drop versions on the floor two ways:
   * the query was capped at 10 releases, and several versions were never cut as
   * GitHub Releases at all even though they shipped.
   */
  async getChangelog(): Promise<{ version: string; notes: string; publishedAt: string }[]> {
    const local = this.parseChangelogFile();
    const dates = await this.fetchReleaseDates();

    if (local.length === 0) {
      // No CHANGELOG on disk (unusual) — fall back to whatever GitHub has.
      return Object.entries(dates).map(([version, meta]) => ({
        version, notes: meta.notes, publishedAt: meta.publishedAt,
      }));
    }

    return local.map((e) => ({
      ...e,
      publishedAt: dates[e.version]?.publishedAt ?? e.publishedAt,
    }));
  }

  /**
   * Parse `## [1.2.3] — 2026-08-25 · *Codename*` sections out of CHANGELOG.md.
   * Everything up to the next `## [` heading is that version's notes.
   */
  private parseChangelogFile(): { version: string; notes: string; publishedAt: string }[] {
    const candidates = [
      path.join(this.projectRoot, 'CHANGELOG.md'),
      path.join(process.cwd(), '..', '..', 'CHANGELOG.md'),
      path.join(process.cwd(), 'CHANGELOG.md'),
    ];

    let raw = '';
    for (const file of candidates) {
      try {
        raw = fs.readFileSync(file, 'utf8');
        break;
      } catch { /* try the next location */ }
    }
    if (!raw) return [];

    const out: { version: string; notes: string; publishedAt: string }[] = [];
    // Two simple passes rather than one nested-quantifier regex: match the
    // heading line, then pull the date out of the remainder. Keeps both
    // patterns at star height 1, so there is no backtracking to reason about.
    //
    // Horizontal whitespace only — `\s` matches newlines, and under /m that let
    // the date group reach onto the following line.
    const heading = /^##[ \t]*\[(\d+\.\d+\.\d+)\][ \t]*([^\n]*)$/gm;
    const dateInHeading = /(\d{4}-\d{2}-\d{2})/;

    const matches = [...raw.matchAll(heading)];
    for (let i = 0; i < matches.length; i++) {
      const m = matches[i];
      const bodyStart = m.index! + m[0].length;
      const bodyEnd = i + 1 < matches.length ? matches[i + 1].index! : raw.length;
      const notes = raw
        .slice(bodyStart, bodyEnd)
        .replace(/\n---\s*$/, '')
        .trim();

      // m[2] is the rest of the heading line ("— 2026-08-25 · *Ledger*");
      // pull the date out of it in a second, trivially-bounded pass.
      const date = dateInHeading.exec(m[2] ?? '')?.[1];

      out.push({
        version: m[1],
        notes,
        publishedAt: date ? new Date(`${date}T00:00:00Z`).toISOString() : '',
      });
    }
    return out;
  }

  /** Best-effort publish dates from GitHub. Never blocks the response. */
  private async fetchReleaseDates(): Promise<Record<string, { publishedAt: string; notes: string }>> {
    return new Promise((resolve) => {
      const req = https.get(
        `https://api.github.com/repos/${this.repoOwner}/${this.repoName}/releases?per_page=100`,
        { headers: { 'User-Agent': 'rem0te-updater', Accept: 'application/vnd.github.v3+json' } },
        (res) => {
          let data = '';
          res.on('data', (c) => (data += c));
          res.on('end', () => {
            try {
              const releases = JSON.parse(data) as Array<Record<string, unknown>>;
              const map: Record<string, { publishedAt: string; notes: string }> = {};
              for (const r of releases) {
                const version = ((r.tag_name as string) ?? '').replace(/^v/, '');
                if (!version) continue;
                map[version] = {
                  publishedAt: (r.published_at as string) ?? '',
                  notes: (r.body as string) ?? '',
                };
              }
              resolve(map);
            } catch {
              resolve({});
            }
          });
        },
      );
      req.on('error', () => resolve({}));
      req.setTimeout(8000, () => { req.destroy(); resolve({}); });
    });
  }

  // ── RustDesk server (hbbs / hbbr) ─────────────────────────────────────────
  //
  // Distinct from both updates above: this is the rendezvous and relay pair
  // this platform runs, not Rem0te and not the client on an endpoint. It had
  // no update path at all — install.sh installed it once and every later run
  // reported "already installed" — so a deployment could sit on a version for
  // as long as nobody thought to check by hand. That is not hypothetical: the
  // /ws/id and /ws/relay routes shipped in 0.8.2 were dead on arrival because
  // 1.1.15 accepts the WebSocket upgrade and immediately drops it, and nothing
  // surfaced that the server was two releases behind.

  /** Where the .deb pair is staged. Fixed, because the sudoers rule names it. */

  private rustdeskServerCache: { release: RustdeskServerRelease; fetchedAt: number } | null = null;

  /**
   * Latest rustdesk-server release, with the SHA-256 GitHub publishes for each
   * asset. Null if GitHub has not been reachable.
   *
   * The digests are the point. These packages are installed with `dpkg -i` as
   * root, and until now nothing checked that the bytes on disk were the bytes
   * the release names — a hostile redirect, a CDN edge or a compromised
   * upstream account would have owned the host. GitHub returns
   * `digest: "sha256:…"` per asset; a release that does not carry one is not
   * installed.
   */
  private async rustdeskServerRelease(): Promise<RustdeskServerRelease | null> {
    if (this.rustdeskServerCache && Date.now() - this.rustdeskServerCache.fetchedAt < 3600_000) {
      return this.rustdeskServerCache.release;
    }
    const stale = () => this.rustdeskServerCache?.release ?? null;
    return new Promise((resolve) => {
      const req = https.get(
        'https://api.github.com/repos/rustdesk/rustdesk-server/releases/latest',
        { headers: { 'User-Agent': 'reboot-remote', Accept: 'application/vnd.github.v3+json' } },
        (res) => {
          let data = '';
          res.on('data', (c) => (data += c));
          res.on('end', () => {
            try {
              const json = JSON.parse(data) as {
                tag_name?: string;
                assets?: { name?: string; browser_download_url?: string; digest?: string }[];
              };
              const version = String(json.tag_name ?? '').replace(/^v/, '');
              if (!/^\d+\.\d+\.\d+$/.test(version)) return resolve(stale());
              const assets: RustdeskServerAsset[] = [];
              for (const a of json.assets ?? []) {
                const sha = /^sha256:([0-9a-f]{64})$/.exec(a.digest ?? '')?.[1];
                // Only https URLs on github.com: the download follows redirects,
                // and the starting point should not be attacker-chosen either.
                if (!a.name || !a.browser_download_url || !sha) continue;
                if (!/^https:\/\/(github\.com|objects\.githubusercontent\.com)\//.test(a.browser_download_url)) continue;
                assets.push({ name: a.name, url: a.browser_download_url, sha256: sha });
              }
              const release = { version, assets };
              this.rustdeskServerCache = { release, fetchedAt: Date.now() };
              resolve(release);
            } catch {
              resolve(stale());
            }
          });
        },
      );
      req.on('error', () => resolve(stale()));
      req.setTimeout(8000, () => { req.destroy(); resolve(stale()); });
    });
  }

  /** Latest rustdesk-server version. Null if GitHub has not been reachable. */
  private async latestRustdeskServerVersion(): Promise<string | null> {
    return (await this.rustdeskServerRelease())?.version ?? null;
  }

  /** `hbbs --version` → "1.1.16". Null when the binary is missing or mute. */
  private installedRustdeskServerVersion(binary: 'hbbs' | 'hbbr'): Promise<string | null> {
    return new Promise((resolve) => {
      // nosemgrep: javascript.lang.security.detect-child-process.detect-child-process -- a fixed binary path, no shell (0.187)
      const proc = spawn(`/usr/bin/${binary}`, ['--version'], { shell: false });
      let out = '';
      proc.stdout.on('data', (d: Buffer) => (out += d.toString()));
      proc.on('error', () => resolve(null));
      proc.on('close', () => {
        const m = out.match(/(\d+\.\d+\.\d+)/);
        resolve(m ? m[1] : null);
      });
    });
  }

  async rustdeskServerStatus() {
    const [latest, hbbs, hbbr] = await Promise.all([
      this.latestRustdeskServerVersion(),
      this.installedRustdeskServerVersion('hbbs'),
      this.installedRustdeskServerVersion('hbbr'),
    ]);

    return {
      latestVersion: latest,
      hbbs,
      hbbr,
      // Both binaries ship from the same release and are meant to match. They
      // can diverge if one .deb failed to install, which is worth showing
      // rather than averaging away.
      mismatched: !!hbbs && !!hbbr && hbbs !== hbbr,
      // Unknown rather than "outdated" when GitHub is unreachable or the
      // binaries are missing — the same rule the client table follows.
      upToDate: latest && hbbs && hbbr
        ? this.compareVersions(hbbs, latest) >= 0 && this.compareVersions(hbbr, latest) >= 0
        : null,
      // WebSocket rendezvous over 443 needs 1.1.16; 1.1.15 accepts the upgrade
      // then drops the connection, with no error on either side.
      websocketCapable: hbbs ? this.compareVersions(hbbs, '1.1.16') >= 0 : null,
    };
  }

  /**
   * Download and install the latest rustdesk-server .deb pair, then restart
   * both units.
   *
   * The restart is the part worth warning about: hbbs holds its online-peer
   * map in memory only, so every endpoint reads as offline until it
   * re-registers — about 30 seconds — and a Connect attempted inside that
   * window fails with "the target device is offline or does not exist".
   */
  async updateRustdeskServer(actor: { userId?: string; ip?: string }) {
    const release = await this.rustdeskServerRelease();
    if (!release) {
      throw new NotFoundException('The latest rustdesk-server version is unavailable right now');
    }
    const latest = release.version;

    const status = await this.rustdeskServerStatus();
    if (status.upToDate && !status.mismatched) {
      return { updated: false, version: latest, message: `Already on ${latest}.` };
    }

    const arch = process.arch === 'arm64' ? 'arm64' : 'amd64';

    const debs = (['hbbs', 'hbbr'] as const).map((which) => {
      const assetName = `rustdesk-server-${which}_${latest}_${arch}.deb`;
      const asset = release.assets.find((a) => a.name === assetName);
      if (!asset) {
        throw new NotFoundException(
          `Release ${latest} does not publish ${assetName} with a checksum. Refusing to install it.`,
        );
      }
      return asset;
    });

    // Root downloads, verifies and installs; this process only names the
    // version and the digests GitHub published. It used to download into a
    // directory it owned and have sudo dpkg install whatever was there, which
    // let anything running as this user install a package of its choosing —
    // and a package's postinst runs as root. 0.185 (§175): and it no longer
    // runs sudo at all. The root-owned host helper (rem0te-hostd) runs the
    // wrapper and the restart, so the API's own sandbox stays on.
    const up = await this.host.change({ id: 'rustdesk.upgrade', version: latest, arch, hbbsSha256: debs[0].sha256, hbbrSha256: debs[1].sha256 }, 900_000);
    if (up.status !== 0) {
      throw new BadGatewayException({
        code: 'HOST_COMMAND_FAILED',
        message: `The RustDesk server upgrade did not complete (${up.refused ?? `exit ${up.status}`}). ${(up.stderr.trim().split('\n').pop() ?? '').slice(0, 300)}`,
      });
    }
    const rs = await this.host.change({ id: 'rustdesk.restart' }, 120_000);
    if (rs.status !== 0) {
      throw new BadGatewayException({
        code: 'HOST_COMMAND_FAILED',
        message: `rustdesk-server ${latest} was installed but hbbs and hbbr did not restart (${rs.refused ?? `exit ${rs.status}`}).`,
      });
    }

    await this.audit.log({
      actorId: actor.userId, actorIp: actor.ip,
      action: 'SETTINGS_UPDATED', resource: 'rustdesk_server', resourceId: 'hbbs+hbbr',
      meta: { from: `${status.hbbs ?? 'unknown'}/${status.hbbr ?? 'unknown'}`, to: latest },
    });

    return {
      updated: true,
      version: latest,
      message: `rustdesk-server updated to ${latest}. Devices re-register within about 30 seconds.`,
    };
  }

  // ── RustDesk client updates on managed endpoints ──────────────────────────
  //
  // Separate from the panel's own version above: this tracks the RustDesk
  // version installed on each endpoint and stages upgrades for them. The
  // endpoint reports `version` on every heartbeat; staging writes a target and
  // the endpoint's next heartbeat response tells it to re-run the installer.

  /** Per-endpoint RustDesk versions plus the latest available release. */
  async rustdeskStatus() {
    const [latest, nodes] = await Promise.all([
      latestRustdeskVersion(),
      this.prisma.rustdeskNode.findMany({
        select: {
          rustdeskId: true, version: true, lastSeenAt: true,
          updateRequestedAt: true, updateTargetVersion: true,
          updateRequestSource: true, updateRequestedById: true, updateHoldReason: true,
          endpoint: { select: { id: true, name: true, hostname: true, isOnline: true, lastSeenAt: true, platform: true, updateChannel: true, signedSeenAt: true, customer: { select: { id: true, name: true } } } },
        },
        orderBy: { hostname: 'asc' },
      }),
    ]);
    // 0.210 (§205): an update staged on a read-only standard agent (before
    // 0.210, or by the policy before it skipped them) is never delivered.
    const undeliverable = await this.trust.undeliverableTo('rustdesk_update');
    const byIds = [...new Set(nodes.map((n) => n.updateRequestedById).filter((x): x is string => !!x))];
    const users = new Map((await this.prisma.user.findMany({
      where: { id: { in: byIds } }, select: { id: true, firstName: true, lastName: true, email: true },
    })).map((u) => [u.id, [u.firstName, u.lastName].filter(Boolean).join(' ') || u.email]));

    const endpoints = nodes.map((n) => ({
      endpointId: n.endpoint?.id ?? null,
      name: n.endpoint?.name ?? n.rustdeskId,
      hostname: n.endpoint?.hostname ?? null,
      platform: n.endpoint?.platform ?? null,
      isOnline: n.endpoint?.isOnline ?? false,
      // 0.35: the agent's heartbeat, not the RustDesk node's — a client update
      // request goes out on that heartbeat, so a silent agent never takes it.
      connectivity: connectivityOf(n.endpoint?.isOnline ?? false, n.endpoint?.lastSeenAt ?? null),
      agentLastSeenAt: n.endpoint?.lastSeenAt ?? null,
      rustdeskId: n.rustdeskId,
      version: n.version ?? null,
      lastSeenAt: n.lastSeenAt,
      updatePending: !!n.updateRequestedAt && !undeliverable(n.endpoint),
      updateTargetVersion: n.updateTargetVersion,
      // Standard agent: an update is never handed to it. Staged or not, the
      // page says "not delivered" and offers the migration instead.
      standardAgent: undeliverable(n.endpoint),
      updateNotDelivered: !!n.updateRequestedAt && undeliverable(n.endpoint),
      notDeliveredText: undeliverable(n.endpoint) ? NOT_DELIVERED_STANDARD_TEXT : null,
      business: n.endpoint?.customer ?? null,
      // Which kind of request this is (0.32): 'manual' goes on the next
      // heartbeat; 'policy' waits for the business's update window.
      updateSource: n.updateRequestedAt ? (n.updateRequestSource === 'POLICY' ? 'policy' : 'manual') : null,
      updateRequestedBy: n.updateRequestedById
        ? { id: n.updateRequestedById, name: users.get(n.updateRequestedById) ?? 'a user no longer here' }
        : null,
      updateHoldReason: n.updateRequestSource === 'POLICY' ? n.updateHoldReason : null,
      // Unknown until the endpoint heartbeats with a version, which only
      // installers from v0.8.2 onward report. Explicitly not "outdated":
      // flagging every pre-upgrade endpoint as out of date would be noise.
      upToDate: latest && n.version ? this.compareVersions(n.version, latest) >= 0 : null,
    }));

    return {
      latestVersion: latest,
      total: endpoints.length,
      outdated: endpoints.filter((e) => e.upToDate === false).length,
      unknown: endpoints.filter((e) => e.upToDate === null).length,
      endpoints,
    };
  }

  /**
   * Stage a RustDesk upgrade. Returns how many endpoints were queued.
   * Endpoints already on the target are skipped rather than pointlessly
   * re-running an installer on them.
   */
  async requestRustdeskUpdate(
    endpointIds: string[] | null,
    actor: { userId?: string; ip?: string },
  ) {
    // A supported-version pin wins over "latest": this one-click path must
    // never stage a release newer than the one the operator approved.
    const pin = (await this.prisma.platformSettings.findUnique({
      where: { id: 'singleton' }, select: { rustdeskPinnedVersion: true },
    }))?.rustdeskPinnedVersion ?? null;
    const latest = pin ?? await latestRustdeskVersion();
    if (!latest) throw new NotFoundException('Latest RustDesk version is unavailable right now');

    const nodes = await this.prisma.rustdeskNode.findMany({
      // An archived computer is one nobody is meant to touch; "update all"
      // re-ran the installer on one anyway.
      where: {
        ...(endpointIds?.length ? { endpointId: { in: endpointIds } } : {}),
        // 0.57 (§70): nor a computer in the unassigned pool, which is handed no work.
        endpoint: { status: { not: 'ARCHIVED' }, customerId: { not: null }, tenantId: { not: null } },
      },
      select: { id: true, endpointId: true, version: true, tenantId: true, endpoint: { select: { platform: true, name: true, updateChannel: true, signedSeenAt: true } } },
    });
    if (!nodes.length) throw new NotFoundException('No matching devices');

    // 0.210 (§205): a read-only standard agent is handed no RustDesk update
    // (standardAgentHandout), so none is staged for it: it is named in
    // `notDelivered`, per computer, instead of sitting as "update pending".
    const undeliverable = await this.trust.undeliverableTo('rustdesk_update');
    const notDelivered = nodes
      .filter((n) => !readOnlyAgentOs(n.endpoint?.platform) && undeliverable(n.endpoint))
      .map((n) => ({ endpointId: n.endpointId, name: n.endpoint?.name ?? null, reason: NOT_DELIVERED_STANDARD, text: NOT_DELIVERED_STANDARD_TEXT }));
    const notDeliveredIds = new Set(notDelivered.map((n) => n.endpointId));

    // Not Linux (0.32) or macOS (0.33): their agents report the RustDesk
    // version but have no update path — they act on nothing the server sends —
    // so a staged upgrade there would show "applies on the next heartbeat"
    // forever. (macOS computers were never updated this way either: before
    // 0.33 they had no heartbeat at all.)
    const targets = nodes.filter(
      (n) => !readOnlyAgentOs(n.endpoint?.platform) && !notDeliveredIds.has(n.endpointId) && (!n.version || this.compareVersions(n.version, latest) < 0),
    );

    // MANUAL (0.32): someone asked, so it goes on the next heartbeat whatever
    // the business's update window says. A computer the update policy had
    // already queued becomes a manual request here, which is the point of
    // clicking Update on it.
    await this.prisma.rustdeskNode.updateMany({
      where: { id: { in: targets.map((t) => t.id) } },
      data: {
        updateRequestedAt: new Date(), updateTargetVersion: latest,
        updateRequestSource: 'MANUAL', updateRequestedById: actor.userId ?? null, updateHoldReason: null, updateHoldAt: null, updatePolicyId: null,
      },
    });

    for (const t of targets) {
      await this.audit.log({
        tenantId: t.tenantId ?? undefined,
        actorId: actor.userId, actorIp: actor.ip,
        action: 'ENDPOINT_UPDATED', resource: 'endpoint', resourceId: t.endpointId,
        meta: { rustdeskFrom: t.version ?? 'unknown', rustdeskTo: latest, source: 'manual' },
      });
    }

    return { requested: targets.length, skipped: nodes.length - targets.length, targetVersion: latest, notDelivered };
  }

  /** Cancel a staged update. */
  async cancelRustdeskUpdate(endpointId: string) {
    const r = await this.prisma.rustdeskNode.updateMany({
      where: { endpointId },
      data: { updateRequestedAt: null, updateTargetVersion: null, updateRequestSource: null, updateRequestedById: null, updateHoldReason: null, updateHoldAt: null, updatePolicyId: null },
    });
    return { cancelled: r.count };
  }

  /**
   * Numeric-segment compare; tolerates junk by treating it as 0.
   *
   * Delegates to common/agent-contract so there is one implementation: this
   * used to be a private copy, and a second copy of version-comparison logic
   * is how two parts of the same page come to disagree about whether a machine
   * is behind.
   */
  private compareVersions(a: string, b: string): number {
    return compareVersions(a, b);
  }
}
