import { BadRequestException, Injectable, Logger, NotFoundException, OnApplicationBootstrap } from '@nestjs/common';
import * as fs from 'fs';
import * as path from 'path';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type { ActorContext } from '../rbac/access-control.service';
import { TrustChangeService } from '../security-controls/trust-change.service';
import { agentVersionView, servedVersionOf, type AgentVersionFacts, type AgentVersionView, type ServedAgentBuild } from '../common/agent-version-view';
import { MSA_GRANT_KEYS_SCHEMA, MSA_GRANT_KEYS_TARGET } from '../msa/grant-key-commands';
import { legacyCodeForTests, standardAgentGate, standardWorkUndeliverable, type HeartbeatGate, type StagedWorkKind } from './standard-agent';
import { isWindowsPlatform } from '../common/platform';
import { runsSignedAgent } from '../common/agent-identity';
import { createHash } from 'crypto';
import { posixMetaParts, posixMetaSource } from './posix-meta';
import { posixVerifiedCommand, type PosixOs } from '../public/posix-verified-command';

/**
 * The portal's side of the signed update chain: a read-only mirror.
 *
 * The repository under UPDATE_REPO_DIR is written offline by
 * `rem0te-release` (tools/windows-installer/cmd/rem0te-release) and copied
 * here. This service serves those files byte-for-byte and never signs
 * anything — there is no key on this host for it to use. What it reports about
 * versions and expiry is "as served", parsed without verification: the agent's
 * verification is the one that counts, and a portal that could vouch for the
 * metadata would be a portal whose compromise mattered.
 */

export type UpdateTrustMode = 'legacy_allowed' | 'signed_only';
export const UPDATE_TRUST_MODES: UpdateTrustMode[] = ['legacy_allowed', 'signed_only'];
export type UpdateTrustModeSource = 'chosen' | 'unsigned';
export interface UpdateTrustModeView {
  mode: UpdateTrustMode;
  legacyPortalMigration: boolean;
  modeSource: UpdateTrustModeSource;
  /** 0.202 (§194): a stored legacy_allowed was retired to signed_only. */
  legacyRetired: boolean;
}

const META_RE = /^(?:[1-9][0-9]{0,6}\.(?:root|targets|snapshot)|timestamp|root)\.json$/;
const SEGMENT_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const AGENT_TARGET = 'windows/rem0te-agent.exe';
/** The tray (0.36): the same signed bytes the standard agent's installer downloads and pins. */
const TRAY_TARGET = 'windows/rem0te-tray.exe';
const INSTALLER_TARGET = 'windows/install.ps1';
/**
 * The verified Linux and macOS install (0.204, sec.posix-install-trust, §197):
 * the signed fleet-wide installers and the verifying bootstrap, all signed by
 * the release signer's publish from the release commit.
 */
export const POSIX_INSTALL_TARGETS = {
  linux: 'linux/install.sh', macos: 'macos/install.sh', bootstrap: 'posix/bootstrap.sh',
  /** 0.212 (§207, sec.posix-rustdesk-signed-digest): the RustDesk version and GitHub's digest per .deb and .dmg, which the bootstrap reads instead of the portal's params. */
  rustdesk: 'posix/rustdesk.txt',
} as const;
/**
 * The verified Windows first install (0.209, sec.windows-install-pinned-bootstrap,
 * §204): the PowerShell bootstrap that walks the same chain from the same
 * pinned root and runs windows/rem0te-agent.exe only by its signed digest.
 */
export const WINDOWS_BOOTSTRAP_TARGET = 'windows/bootstrap.ps1';

/**
 * 0.217 (§212): whether a Windows bootstrap's param() block declares
 * -RelayHost and -RelayKey (tools/windows-bootstrap/rem0te-install-verified.ps1).
 */
export function bootstrapTakesRelay(src: string): boolean {
  const head = src.slice(0, src.search(/^\$ErrorActionPreference/m) >>> 0);
  return /^\s*\[string\]\$RelayHost = '',\r?$/m.test(head) && /^\s*\[string\]\$RelayKey = '',\r?$/m.test(head);
}

export interface PosixTargetView { name: string; sha256: string; length: number; version: string | null; commit: string | null }
export interface PosixInstallView {
  /** True when the bootstrap and at least one platform's installer are published. */
  available: boolean;
  /** SHA-256 of metadata/1.root.json as served: the value the operator pins, the root the Windows agent embeds. */
  rootSha256: string | null;
  bootstrap: PosixTargetView | null;
  linux: PosixTargetView | null;
  macos: PosixTargetView | null;
  /** 0.209 (§204): the Windows bootstrap, and whether the signed agent it installs is published. */
  windowsBootstrap: PosixTargetView | null;
  windowsAgent: boolean;
  /** True when the root, the Windows bootstrap and the signed agent are all published. */
  windowsAvailable: boolean;
  /**
   * 0.217 (§212, sec.windows-install-relay-pin): the published Windows
   * bootstrap takes -RelayHost/-RelayKey (read from its bytes, the ones the
   * command pins). A bootstrap from 0.209–0.216 binds its parameters
   * strictly and would refuse them, so the console passes them only then.
   */
  windowsRelayPin: boolean;
  /**
   * 0.212 (§207): the RustDesk version the published posix/rustdesk.txt
   * names, read as served (display only: the bootstrap verifies the file
   * itself). Null when the release does not sign one (published before
   * 0.212), or it cannot be read.
   */
  rustdeskVersion: string | null;
}

interface Role { version: number; expires: string }
interface TargetEntry { length: number; hashes: { sha256?: string }; custom?: Record<string, unknown> }

export interface MirrorStatus {
  configured: boolean;
  reason?: string;
  roles?: { root: Role & { threshold: number; keys: number }; targets: Role; snapshot: Role; timestamp: Role };
  targets?: { name: string; length: number; sha256: string; custom?: Record<string, unknown> }[];
  warnings: string[];
}

/** What undeliverableTo reads of a computer. */
export interface StandardAgentFacts { platform: string | null; updateChannel?: string | null; signedSeenAt?: Date | null }

@Injectable()
export class UpdateTrustService implements OnApplicationBootstrap {
  private readonly logger = new Logger(UpdateTrustService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly trust: TrustChangeService,
  ) {}

  /**
   * 0.202 (§194): at start-up, retire a stored legacy_allowed (mode() does
   * it, audited once) and supersede any open review asking for it, so an
   * upgrade never keeps sending code to standard agents until something
   * happens to read the mode. Best-effort: mode() retires it on any read.
   */
  async onApplicationBootstrap(): Promise<void> {
    try {
      await this.mode();
      await this.retirePendingLegacyRequests();
    } catch (e) {
      this.logger.warn(`Legacy allowed retirement at start-up: ${String(e)}`);
    }
  }

  /** Absolute repository directory, or null when unset. */
  repoDir(): string | null {
    const d = process.env.UPDATE_REPO_DIR?.trim();
    if (!d || !path.isAbsolute(d)) return null;
    return d;
  }

  isConfigured(): boolean {
    const d = this.repoDir();
    return !!d && fs.existsSync(path.join(d, 'metadata', 'root.json')) && fs.existsSync(path.join(d, 'metadata', 'timestamp.json'));
  }

  // ── Mirror ────────────────────────────────────────────────────────────────

  /** Resolve a metadata file name to a path inside the repository, or 404. */
  metadataPath(file: string): string {
    const d = this.repoDir();
    if (!d || !META_RE.test(file)) throw new NotFoundException();
    return this.contained(path.join(d, 'metadata'), [file]);
  }

  /**
   * Resolve a target path (`windows/<sha256>.install.ps1`). Every segment is
   * checked against a strict charset, the result must stay inside targets/
   * after symlinks are resolved, and it must be a regular file.
   */
  targetPath(segments: string[]): string {
    return this.resolveTarget(segments).real;
  }

  /** The sendFile root comes from configuration alone, never the request. */
  targetDownload(segments: string[]): { root: string; name: string } {
    const { root, name } = this.resolveTarget(segments);
    return { root, name };
  }

  private resolveTarget(segments: string[]): { root: string; name: string; real: string } {
    const d = this.repoDir();
    if (!d || !this.validTarget(segments)) throw new NotFoundException();
    let root: string;
    try {
      root = path.join(fs.realpathSync(d), 'targets');
    } catch {
      throw new NotFoundException();
    }
    const real = this.contained(root, segments);
    // A symlink replacing targets/ itself can change contained()'s base.
    // Check the canonical result against the configured boundary as well.
    if (!real.startsWith(root + path.sep)) throw new NotFoundException();
    const name = path.relative(root, real);
    if (path.isAbsolute(name) || !this.validTarget(name.split(path.sep))) throw new NotFoundException();
    return { root, name, real };
  }

  private validTarget(segments: string[]): boolean {
    return segments.length > 0 && segments.length <= 5
      && segments.every((s) => typeof s === 'string' && SEGMENT_RE.test(s) && !s.includes('..'));
  }

  private contained(base: string, segments: string[]): string {
    let realBase: string;
    let real: string;
    try {
      realBase = fs.realpathSync(base);
      // nosemgrep: javascript.lang.security.audit.path-traversal.path-join-resolve-traversal.path-join-resolve-traversal -- contained(): realpath and a prefix check follow on the next lines (0.187)
      real = fs.realpathSync(path.join(base, ...segments));
    } catch {
      throw new NotFoundException();
    }
    if (real !== realBase && !real.startsWith(realBase + path.sep)) throw new NotFoundException();
    if (!fs.statSync(real).isFile()) throw new NotFoundException();
    return real;
  }

  // ── Status (as served, unverified) ────────────────────────────────────────

  private readJson<T>(p: string): T | null {
    try { return JSON.parse(fs.readFileSync(p, 'utf8')) as T; } catch { return null; }
  }

  private loadServed() {
    const d = this.repoDir();
    if (!d) return null;
    // nosemgrep: javascript.lang.security.audit.path-traversal.path-join-resolve-traversal.path-join-resolve-traversal -- f is one of the constant metadata file names (0.187)
    const m = (f: string) => this.readJson<{ signed: Record<string, unknown> }>(path.join(d, 'metadata', f));
    const root = m('root.json');
    const ts = m('timestamp.json');
    if (!root || !ts) return null;
    const snapV = (ts.signed.meta as Record<string, { version: number }>)?.['snapshot.json']?.version;
    const snap = snapV ? m(`${snapV}.snapshot.json`) : null;
    const tgV = (snap?.signed.meta as Record<string, { version: number }> | undefined)?.['targets.json']?.version;
    const targets = tgV ? m(`${tgV}.targets.json`) : null;
    return { root, ts, snap, targets };
  }

  status(now = new Date()): MirrorStatus {
    const warnings: string[] = [];
    if (!this.repoDir()) return { configured: false, reason: 'UPDATE_REPO_DIR is not set (or not an absolute path).', warnings };
    const s = this.loadServed();
    if (!s || !s.snap || !s.targets) return { configured: false, reason: 'The repository is incomplete: root.json, timestamp.json, and the snapshot and targets they name must all be present.', warnings };
    const role = (x: { signed: Record<string, unknown> }): Role => ({ version: Number(x.signed.version), expires: String(x.signed.expires) });
    const rootRoles = s.root.signed.roles as Record<string, { keyids: string[]; threshold: number }>;
    const roles = {
      root: { ...role(s.root), threshold: rootRoles.root?.threshold ?? 0, keys: rootRoles.root?.keyids.length ?? 0 },
      targets: role(s.targets), snapshot: role(s.snap), timestamp: role(s.ts),
    };
    for (const [name, r] of Object.entries(roles)) {
      const left = new Date(r.expires).getTime() - now.getTime();
      if (left <= 0) warnings.push(`${name} metadata has expired: every agent will refuse updates until it is re-signed.`);
      else if (left < 48 * 3600_000) warnings.push(`${name} metadata expires within 48 hours (${r.expires}).`);
    }
    if (roles.root.threshold < 2) warnings.push('Root threshold is 1: a single stolen root key can re-key the whole chain.');
    const entries = (s.targets.signed.targets ?? {}) as Record<string, TargetEntry>;
    const targets = Object.entries(entries).map(([name, t]) => ({ name, length: t.length, sha256: t.hashes?.sha256 ?? '', ...(t.custom ? { custom: t.custom } : {}) }))
      .sort((a, b) => a.name.localeCompare(b.name));
    if (!entries[AGENT_TARGET]) warnings.push(`No ${AGENT_TARGET} target: the signed bootstrap cannot install.`);
    if (!entries[INSTALLER_TARGET]) warnings.push(`No ${INSTALLER_TARGET} target: the signed bootstrap cannot install.`);
    return { configured: true, roles, targets, warnings };
  }

  /** The served file for a named target, by its signed digest. */
  targetFile(name: string): { path: string; sha256: string; length: number } | null {
    const s = this.loadServed();
    const t = (s?.targets?.signed.targets as Record<string, TargetEntry> | undefined)?.[name];
    const sha = t?.hashes?.sha256;
    if (!t || !sha || !/^[0-9a-f]{64}$/.test(sha)) return null;
    const segs = name.split('/');
    segs[segs.length - 1] = `${sha}.${segs[segs.length - 1]}`;
    try { return { path: this.targetPath(segs), sha256: sha, length: t.length }; } catch { return null; }
  }

  agentTarget() { return this.targetFile(AGENT_TARGET); }

  /**
   * 0.315.1 (ra.linux-reinstall, §325): the RustDesk version and Linux
   * package digests the published signed posix/rustdesk.txt names (§207),
   * every line checked; null when no release signs one or it does not
   * parse. What a Linux reinstall's plan names; the worker reads the same
   * file through the signed chain and refuses a plan that differs.
   */
  signedRustdeskRelease(): { version: string; linux: { x86_64: string; aarch64: string } } | null {
    const t = this.targetFile(POSIX_INSTALL_TARGETS.rustdesk);
    if (!t || t.length > 4096) return null;
    let text: string;
    try { text = fs.readFileSync(t.path, 'utf8'); } catch { return null; }
    const kv = new Map<string, string>();
    for (const l of text.replace(/\n$/, '').split('\n')) {
      const i = l.indexOf('=');
      if (i < 1 || kv.has(l.slice(0, i))) return null;
      kv.set(l.slice(0, i), l.slice(i + 1));
    }
    const version = kv.get('version') ?? '';
    const x = kv.get('linux_x86_64') ?? '', a = kv.get('linux_aarch64') ?? '';
    const sha = (v: string) => v === '' || /^[0-9a-f]{64}$/.test(v);
    if (kv.get('schema') !== 'rem0te-posix-rustdesk/1' || !/^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$/.test(version) || !sha(x) || !sha(a) || (!x && !a)) return null;
    return { version, linux: { x86_64: x, aarch64: a } };
  }

  /**
   * One metadata file as the POSIX bootstrap reads it (0.204, §197): the
   * canonical bytes its signatures cover, or the signatures as lines. Null
   * (404) for a name outside the closed pattern or a file that is missing
   * or not signed metadata. Served unverified, as everything here is.
   */
  posixMeta(file: string): Buffer | null {
    const src = posixMetaSource(file);
    if (!src) return null;
    let raw: string;
    try { raw = fs.readFileSync(this.metadataPath(src.metadataFile), 'utf8'); } catch { return null; }
    const parts = posixMetaParts(raw);
    if (!parts) return null;
    return src.part === 'signed' ? parts.signed : Buffer.from(parts.sigs, 'utf8');
  }

  /**
   * What the console needs to show the verified Linux and macOS command
   * (0.204, §197), read as served. The pinned value is the SHA-256 of
   * 1.root.json: the operator compares it once with the signer's status
   * command on the server (STATUS_COMMAND, agent-migration.ts), which reads
   * the same file without the portal's TLS in between.
   */
  posixInstall(): PosixInstallView {
    const none: PosixInstallView = { available: false, rootSha256: null, bootstrap: null, linux: null, macos: null, windowsBootstrap: null, windowsAgent: false, windowsAvailable: false, windowsRelayPin: false, rustdeskVersion: null };
    if (!this.isConfigured()) return none;
    let rootSha256: string | null;
    try { rootSha256 = createHash('sha256').update(fs.readFileSync(this.metadataPath('1.root.json'))).digest('hex'); } catch { rootSha256 = null; }
    const entries = (this.loadServed()?.targets?.signed.targets ?? {}) as Record<string, TargetEntry>;
    const view = (name: string): PosixTargetView | null => {
      const f = this.targetFile(name);
      if (!f) return null;
      const c = entries[name]?.custom ?? {};
      const version = typeof c.version === 'string' && /^\d+\.\d+\.\d+$/.test(c.version) ? c.version : null;
      const commit = typeof c.commit === 'string' && /^[0-9a-f]{40}$/.test(c.commit) ? c.commit : null;
      return { name, sha256: f.sha256, length: f.length, version, commit };
    };
    const bootstrap = view(POSIX_INSTALL_TARGETS.bootstrap);
    const linux = view(POSIX_INSTALL_TARGETS.linux);
    const macos = view(POSIX_INSTALL_TARGETS.macos);
    let rustdeskVersion: string | null = null;
    const rd = this.targetFile(POSIX_INSTALL_TARGETS.rustdesk);
    if (rd && rd.length <= 4096) {
      try { rustdeskVersion = /^version=(\d{1,6}\.\d{1,6}\.\d{1,6})$/m.exec(fs.readFileSync(rd.path, 'utf8'))?.[1] ?? null; } catch { rustdeskVersion = null; }
    }
    const windowsBootstrap = view(WINDOWS_BOOTSTRAP_TARGET);
    const windowsAgent = !!this.agentTarget();
    let windowsRelayPin = false;
    const wb = windowsBootstrap ? this.targetFile(WINDOWS_BOOTSTRAP_TARGET) : null;
    if (wb && wb.length <= 1 << 20) {
      try { windowsRelayPin = bootstrapTakesRelay(fs.readFileSync(wb.path, 'latin1')); } catch { windowsRelayPin = false; }
    }
    return {
      available: !!(rootSha256 && bootstrap && (linux || macos)), rootSha256, bootstrap, linux, macos,
      windowsBootstrap, windowsAgent, windowsAvailable: !!(rootSha256 && windowsBootstrap && windowsAgent), windowsRelayPin, rustdeskVersion,
    };
  }

  /**
   * The verified Linux and macOS command for an enrolment token, as the
   * public API returns it (0.212, sec.posix-verified-everywhere, §207). The
   * same decision as GET /public/install/posix/info (public.controller.ts
   * posixInfo), which the console reads: verified when the release publishes
   * the bootstrap and this platform's installer and the relay is set; the
   * unverified one-liner is offered except in signed_only with the verified
   * command available. The relay host and key are the first tenant
   * settings', as rustdesk-config and posixInfo read them (public values).
   */
  async posixCommandFor(base: string, os: PosixOs, token: string, options: readonly string[] = []): Promise<{ verifiedCommand: string | null; legacyOffered: boolean }> {
    const v = this.posixInstall();
    if (!v.available || !v[os]) return { verifiedCommand: null, legacyOffered: true };
    const t = await this.prisma.tenantSettings.findFirst({ select: { rustdeskRelayHost: true, rustdeskPublicKey: true }, orderBy: { createdAt: 'asc' } });
    const verifiedCommand = posixVerifiedCommand(base, {
      rootSha256: v.rootSha256, bootstrapSha256: v.bootstrap?.sha256 ?? null,
      relayHost: t?.rustdeskRelayHost ?? null, relayKey: t?.rustdeskPublicKey ?? null,
    }, os, token, options);
    const trust = await this.mode();
    return { verifiedCommand, legacyOffered: !(verifiedCommand !== null && trust.mode === 'signed_only') };
  }

  /**
   * The published signed agent for display (0.70.1): its sha256 and the
   * release label the publish recorded in `custom.version`. The binary is
   * reproducible and carries no version, so several releases can publish the
   * same bytes; this label is the newest release that did.
   */
  servedAgent(): ServedAgentBuild | null {
    const t = this.agentTarget();
    if (!t) return null;
    const custom = (this.loadServed()?.targets?.signed.targets as Record<string, TargetEntry> | undefined)?.[AGENT_TARGET]?.custom;
    return { sha256: t.sha256, version: servedVersionOf(custom) };
  }

  /** agentVersionView against the published signed agent — what the console shows as a computer's agent version. */
  agentVersionOf(f: AgentVersionFacts, served: ServedAgentBuild | null = this.servedAgent()): AgentVersionView {
    return agentVersionView(f, served);
  }
  trayTarget() { return this.targetFile(TRAY_TARGET); }

  /**
   * 0.72 (Managed Secure Access): the grant key ids in the published
   * msa/grant-keys.json, read as served and unverified — the console's
   * "is it published yet" and the cutover gate. Agents verify the file
   * through the signed chain themselves; nothing here is trusted by them.
   * Strict: anything that is not the schema yields no ids.
   */
  publishedMsaGrantKeyIds(): string[] {
    const t = this.targetFile(MSA_GRANT_KEYS_TARGET);
    if (!t || t.length > 16_384) return [];
    try {
      const doc = JSON.parse(fs.readFileSync(t.path, 'utf8')) as { schema?: unknown; keys?: unknown };
      if (doc.schema !== MSA_GRANT_KEYS_SCHEMA || !Array.isArray(doc.keys)) return [];
      return doc.keys
        .map((k) => (k && typeof k === 'object' ? (k as { keyId?: unknown }).keyId : null))
        .filter((k): k is string => typeof k === 'string' && /^[0-9a-f]{16}$/.test(k));
    } catch {
      return [];
    }
  }

  /** Signed RustDesk builds, newest first, from targets custom metadata or name. */
  signedRustdeskVersions(): string[] {
    const s = this.loadServed();
    const names = Object.keys((s?.targets?.signed.targets ?? {}) as Record<string, unknown>);
    return names
      .map((n) => /^windows\/rustdesk\/rustdesk-([0-9.]{3,32})-x86_64\.exe$/.exec(n)?.[1])
      .filter((v): v is string => !!v && dottedVersion(v))
      .sort((a, b) => cmp(b, a));
  }

  // ── Mode ──────────────────────────────────────────────────────────────────

  /**
   * The effective mode, and where it came from (0.193, daily audit
   * 2026-12-12 item 1):
   *
   *   chosen    someone set it (audited; loosening was reviewed);
   *   unsigned  nobody chose and there is no signed repository, so the
   *             legacy path is the only way anything installs. The console
   *             says so.
   *
   * Nobody chose and a signed repository is configured: signed_only. That is
   * recorded once, by one conditional write from NULL, and audited with no
   * actor, so it does not silently revert if the repository later goes
   * missing. Before 0.193 the default was legacy_allowed whatever was set up.
   */
  async mode(): Promise<UpdateTrustModeView> {
    const s = await this.prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { updateTrustMode: true, legacyPortalMigration: true, legacyRetiredAt: true } });
    const raw = s?.updateTrustMode ?? null;
    const legacyPortalMigration = !!s?.legacyPortalMigration;
    const legacyRetired = !!s?.legacyRetiredAt;
    // 0.202 (§194): Legacy allowed can no longer be chosen, and a stored one is retired.
    if (raw === 'legacy_allowed' && !legacyCodeForTests()) return this.retireLegacy(legacyPortalMigration);
    if (raw !== null && (UPDATE_TRUST_MODES as string[]).includes(raw)) return { mode: raw as UpdateTrustMode, legacyPortalMigration, modeSource: 'chosen', legacyRetired };
    if (!this.isConfigured()) return { mode: 'legacy_allowed', legacyPortalMigration, modeSource: 'unsigned', legacyRetired };
    await this.recordSignedDefault(s !== null);
    return { mode: 'signed_only', legacyPortalMigration, modeSource: 'chosen', legacyRetired };
  }

  /**
   * 0.202 (§194): a stored legacy_allowed becomes signed_only, by one
   * conditional write from legacy_allowed that stamps legacyRetiredAt, and is
   * audited by whichever read made that write (so once, however many race).
   * Portal migration is turned off with it: under Legacy allowed it changed
   * nothing, and carried into Signed only it would hand every standard agent
   * the migration at once. A computer's own migration request still goes out
   * (gate `retired`). The tightening stands even if the audit write fails;
   * that failure is logged as an error.
   */
  private async retireLegacy(hadPortalMigration: boolean): Promise<UpdateTrustModeView> {
    const r = await this.prisma.platformSettings.updateMany({
      where: { id: 'singleton', updateTrustMode: 'legacy_allowed' },
      data: { updateTrustMode: 'signed_only', legacyPortalMigration: false, legacyRetiredAt: new Date() },
    });
    if (r.count === 1) {
      try {
        await this.audit.logOrFail({
          action: 'PLATFORM_SETTINGS_UPDATED', resource: 'update_trust', resourceId: 'singleton',
          meta: { before: { mode: 'legacy_allowed', legacyPortalMigration: hadPortalMigration }, after: { mode: 'signed_only', legacyPortalMigration: false }, reason: 'legacy_allowed_retired' },
        });
      } catch (e) {
        this.logger.error(`Legacy allowed was retired to Signed only, but the audit entry could not be written: ${String(e)}`);
      }
    }
    return { mode: 'signed_only', legacyPortalMigration: false, modeSource: 'chosen', legacyRetired: true };
  }

  /**
   * 0.202 (§194): an open trust review asking for legacy_allowed can no
   * longer be applied. Each is superseded, and the set audited once.
   */
  async retirePendingLegacyRequests(): Promise<number> {
    const open = await this.prisma.trustChangeRequest.findMany({
      where: { kind: 'update_trust', status: 'PENDING', payload: { path: ['value', 'mode'], equals: 'legacy_allowed' } },
      select: { id: true },
    });
    if (!open.length) return 0;
    const w = await this.prisma.trustChangeRequest.updateMany({ where: { id: { in: open.map((o) => o.id) }, status: 'PENDING' }, data: { status: 'SUPERSEDED' } });
    if (w.count > 0) {
      await this.audit.log({
        action: 'TRUST_CHANGE_DECIDED', resource: 'trust_change', resourceId: open[0].id,
        meta: { kind: 'update_trust', decision: 'SUPERSEDED', reason: 'legacy_allowed_retired', requests: open.map((o) => o.id) },
      });
    }
    return w.count;
  }

  /** The one write of the signed default: from NULL only, audited once. */
  private async recordSignedDefault(rowExists: boolean): Promise<void> {
    let wrote = false;
    if (rowExists) {
      const r = await this.prisma.platformSettings.updateMany({ where: { id: 'singleton', updateTrustMode: null }, data: { updateTrustMode: 'signed_only' } });
      wrote = r.count === 1;
    } else {
      try {
        await this.prisma.platformSettings.create({ data: { id: 'singleton', updateTrustMode: 'signed_only' } });
        wrote = true;
      } catch { /* another request created it first; it decides */ }
    }
    if (wrote) {
      await this.audit.log({ action: 'PLATFORM_SETTINGS_UPDATED', resource: 'update_trust', resourceId: 'singleton', meta: { before: null, after: { mode: 'signed_only' }, reason: 'signing_configured_default' } });
    }
  }

  /**
   * Tightening (→ signed_only, or turning portal migration off) applies at
   * once. Loosening (→ legacy_allowed, or turning portal migration on) widens
   * what a compromised portal can execute on legacy agents, so it goes to an
   * independent reviewer like every other trust widening.
   */
  async setMode(actor: ActorContext, next: { mode: UpdateTrustMode; legacyPortalMigration: boolean }) {
    if (!UPDATE_TRUST_MODES.includes(next.mode)) throw new BadRequestException('Unknown update trust mode');
    // 0.202 (§194): Legacy allowed is retired. Nobody sets it, reviewed or not.
    if (next.mode === 'legacy_allowed') throw new BadRequestException(LEGACY_ALLOWED_RETIRED);
    if (next.mode === 'signed_only' && !this.isConfigured()) {
      throw new BadRequestException({ code: 'UPDATE_REPO_NOT_CONFIGURED', message: 'Signed-only needs a signed update repository (UPDATE_REPO_DIR). Without one no agent could install or update at all.' });
    }
    const cur = await this.mode();
    const widening: string[] = [];
    if (!cur.legacyPortalMigration && next.legacyPortalMigration) widening.push('legacy agents may fetch a portal-served migration script');
    if (widening.length) {
      return this.trust.request(actor, { kind: 'update_trust', target: 'singleton', before: cur, after: next, payload: next, widening });
    }
    const data = { updateTrustMode: next.mode, legacyPortalMigration: next.legacyPortalMigration };
    await this.prisma.platformSettings.upsert({ where: { id: 'singleton' }, update: data, create: { id: 'singleton', ...data } });
    await this.audit.log({ actorId: actor.userId, action: 'PLATFORM_SETTINGS_UPDATED', resource: 'update_trust', resourceId: 'singleton', meta: { before: cur, after: next } });
    return { pendingReview: false, ...next };
  }

  // ── Containment, per heartbeat ────────────────────────────────────────────

  /**
   * What a heartbeat may hand this agent (standard-agent.ts). A legacy
   * agent's only update path is `irm | iex` of the portal's installer. From
   * 0.202 (§194) it is never `pass` outside the test switch: Signed only
   * withholds, portal migration hands every standard agent the migration,
   * and a retired Legacy allowed hands a computer only its own migration.
   * An unsigned server (no repository) withholds too: its installer is
   * still served to a person who runs it, never asked for by a heartbeat.
   */
  async gateForHeartbeat(channel: 'signed' | 'legacy'): Promise<HeartbeatGate> {
    if (channel === 'signed') return 'pass';
    const m = await this.mode();
    return standardAgentGate({
      mode: m.mode, legacyPortalMigration: m.legacyPortalMigration, legacyRetired: m.legacyRetired,
      // Read only where it decides anything, as before 0.202: the served metadata is parsed unverified.
      signedAgentPublished: m.mode === 'signed_only' && m.legacyPortalMigration && !!this.agentTarget(), testSwitch: legacyCodeForTests(),
    });
  }

  /**
   * 0.210 (§205): which computers `kind` of staged work can never reach now.
   * The gate is read once; the predicate answers per computer: a Windows
   * computer that does not run the signed agent (the sticky rule,
   * common/agent-identity.ts, the same test refuseOnStandardAgent applies),
   * while standardWorkUndeliverable says the heartbeat would drop it. Staging
   * paths skip those computers and say so; views label what is already
   * staged on them as not delivered instead of pending.
   */
  async undeliverableTo(kind: StagedWorkKind): Promise<(ep: StandardAgentFacts | null | undefined) => boolean> {
    const blocked = standardWorkUndeliverable(await this.gateForHeartbeat('legacy'), kind);
    const now = new Date();
    return (ep) => blocked && !!ep && isWindowsPlatform(ep.platform)
      && !runsSignedAgent({ updateChannel: ep.updateChannel ?? null, signedSeenAt: ep.signedSeenAt ?? null }, now);
  }

  /**
   * 0.202 (§194): standard agents left, for the console's fleet notice:
   * Windows computers that are not archived, report a standard agent and
   * have not reported the signed one.
   */
  async standardAgentCount(): Promise<number> {
    return this.prisma.endpoint.count({
      where: {
        status: { not: 'ARCHIVED' }, platform: { startsWith: 'win', mode: 'insensitive' }, agentVersion: { not: null },
        OR: [{ updateChannel: null }, { updateChannel: { not: 'signed' } }],
      },
    });
  }

  // ── Inventory ─────────────────────────────────────────────────────────────

  async inventory() {
    const served = this.status();
    const rootV = served.roles?.root.version ?? null;
    const rows = await this.prisma.endpoint.findMany({
      where: { platform: { equals: 'Windows', mode: 'insensitive' } },
      select: { id: true, hostname: true, name: true, agentVersion: true, updateChannel: true, agentSha256: true, signedSeenAt: true, trustRootVersion: true, targetsVersion: true, trustReportedAt: true, lastSeenAt: true, isOnline: true, tenantId: true, customer: { select: { id: true, name: true } } },
      orderBy: { lastSeenAt: 'desc' },
      take: 2000,
    });
    const counts = { signed: 0, legacy: 0, signedBehindRoot: 0 };
    const legacy: typeof rows = [];
    const behind: typeof rows = [];
    for (const r of rows) {
      if (r.updateChannel === 'signed') {
        counts.signed++;
        if (rootV && (r.trustRootVersion ?? 0) < rootV) { counts.signedBehindRoot++; behind.push(r); }
      } else { counts.legacy++; legacy.push(r); }
    }
    const servedAgent = this.servedAgent();
    const shape = (r: (typeof rows)[number]) => ({
      id: r.id, hostname: r.hostname ?? r.name, business: r.customer ? { id: r.customer.id, name: r.customer.name } : null,
      agentVersion: r.agentVersion, versionView: this.agentVersionOf(r, servedAgent), channel: r.updateChannel ?? 'legacy', trustRootVersion: r.trustRootVersion, targetsVersion: r.targetsVersion,
      reportedAt: r.trustReportedAt, lastSeenAt: r.lastSeenAt, online: r.isOnline,
    });
    return { counts, currentRootVersion: rootV, legacy: legacy.slice(0, 500).map(shape), behindRoot: behind.slice(0, 500).map(shape) };
  }
}

export const LEGACY_ALLOWED_RETIRED = {
  code: 'LEGACY_ALLOWED_RETIRED',
  message: 'Legacy allowed is retired (0.202): the portal no longer hands standard agents anything to run. They report read-only until they are migrated to the signed agent; allow portal migration (reviewed) or migrate them from each device page.',
};

function dottedVersion(v: string): boolean {
  const parts = v.split('.');
  return parts.length >= 2 && parts.length <= 4 && parts.every((p) => /^[0-9]{1,6}$/.test(p));
}

function cmp(a: string, b: string): number {
  const pa = a.split('.').map(Number); const pb = b.split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}
