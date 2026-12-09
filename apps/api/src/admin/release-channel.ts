/**
 * Release channels (0.163, §154): what the Updates page says about the
 * panel's version against the releases that exist, and the refusal the
 * removed in-app updater answers with.
 *
 * Pure: no import, no clock, no file, no network. The service reads
 * `version.json`, GitHub's latest release and the signed repository's
 * published label, and hands the strings in.
 *
 * Owner decision of 2026-12-09: the panel never upgrades itself. The old
 * updater could not work (published tags are lightweight, so its signature
 * check refused every one), deployed only the web app (no API, no
 * migrations, no Prisma client, no production manifest) and was started by a
 * GET with no fresh confirmation and no audit row. The supported path is the
 * documented upgrade in docs/updates.md.
 */

/** Where the supported upgrade and recovery path is written down. */
export const UPGRADE_DOC = 'docs/updates.md#upgrading-the-panel';
export const UPGRADE_DOC_URL = 'https://github.com/agit8or1/rem0te/blob/main/docs/updates.md#upgrading-the-panel';

export const PANEL_UPDATE_REFUSED = {
  code: 'PANEL_UPDATE_REFUSED',
  message:
    'The panel does not upgrade itself. Upgrade with the documented path (back up, migrate, ' +
    'deploy the API and the web app, regenerate the production manifest, restart), in ' +
    `${UPGRADE_DOC}.`,
  docs: UPGRADE_DOC,
  docsUrl: UPGRADE_DOC_URL,
} as const;

const VERSION_RE = /^\d{1,5}\.\d{1,5}\.\d{1,5}$/;

/** A plain x.y.z, or null. A tag's leading `v` is dropped first. */
export function cleanVersion(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const v = raw.trim().replace(/^v/, '');
  return v.length <= 17 && VERSION_RE.test(v) ? v : null;
}

/** -1, 0 or 1; both must be clean x.y.z. */
export function compareDotted(a: string, b: string): number {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] > pb[i] ? 1 : -1;
  return 0;
}

export type ChannelState =
  /** A release newer than the panel is published (GitHub or the signed record). */
  | 'newer_published'
  /** The panel matches the newest published release. */
  | 'current'
  /** The panel is ahead of GitHub's latest release: GitHub is behind the code. */
  | 'github_behind'
  /** GitHub could not be read; only the signed record (if any) is known. */
  | 'github_unreadable'
  /** Neither source could be read. */
  | 'unknown';

export interface ChannelInput {
  /** version.json's version. */
  panel: string;
  /** GitHub's `releases/latest` tag, or null when it could not be read. */
  github: string | null;
  /** The release label the isolated signing process recorded on the published agent, or null. */
  signed: string | null;
}

export interface ChannelView {
  state: ChannelState;
  panel: string;
  github: string | null;
  signed: string | null;
  /** The newest version either source names, or null. */
  latest: string | null;
  latestSource: 'github' | 'signed' | null;
  /** True only for `newer_published`. Never true on an unread source. */
  hasUpdate: boolean;
  /** One sentence, in words, that never says "up to date" unless it is. */
  message: string;
}

/**
 * Compare the panel with the newest release that GitHub or the signed record
 * names. Unknown is never "up to date", and a GitHub that is behind the code
 * is said to be behind rather than read as "no update".
 */
export function releaseChannel(input: ChannelInput): ChannelView {
  const panel = cleanVersion(input.panel) ?? input.panel;
  const github = cleanVersion(input.github);
  const signed = cleanVersion(input.signed);
  const base = { panel, github, signed };
  const panelOk = cleanVersion(panel) !== null;

  let latest: string | null = null;
  let latestSource: 'github' | 'signed' | null = null;
  for (const [v, src] of [[github, 'github'], [signed, 'signed']] as const) {
    if (v && (!latest || compareDotted(v, latest) > 0)) { latest = v; latestSource = src; }
  }

  if (!panelOk) {
    return { ...base, state: 'unknown', latest, latestSource, hasUpdate: false, message: 'This panel\'s version.json could not be read, so nothing can be compared.' };
  }
  if (!latest) {
    return { ...base, state: 'unknown', latest, latestSource, hasUpdate: false, message: `GitHub's latest release could not be read and no signed release is recorded here, so whether v${panel} is current is unknown.` };
  }
  if (compareDotted(latest, panel) > 0) {
    const where = latestSource === 'github' ? 'on GitHub' : 'in this server\'s signed release record';
    return { ...base, state: 'newer_published', latest, latestSource, hasUpdate: true, message: `v${latest} is published ${where}; this panel runs v${panel}. Upgrade with the documented path.` };
  }
  if (!github) {
    return { ...base, state: 'github_unreadable', latest, latestSource, hasUpdate: false, message: `GitHub's latest release could not be read. The newest signed release recorded here is v${signed}, which is not newer than this panel (v${panel}).` };
  }
  if (compareDotted(github, panel) < 0) {
    return { ...base, state: 'github_behind', latest, latestSource, hasUpdate: false, message: `GitHub's latest published release is v${github}, behind this panel's v${panel}. GitHub is behind the code: releases after v${github} were deployed without a published GitHub release.` };
  }
  return { ...base, state: 'current', latest, latestSource, hasUpdate: false, message: `v${panel} is the newest published release.` };
}

/** What deploy/scripts/install.sh records when it runs (0.163). */
export interface InstallRecord { version: string; commit: string | null; installedAt: string }

const COMMIT_RE = /^[0-9a-f]{7,40}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

/** Parse install-record.json strictly; anything else is null (not recorded). */
export function parseInstallRecord(raw: unknown): InstallRecord | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const version = cleanVersion(r.installerVersion);
  const installedAt = typeof r.installedAt === 'string' && ISO_RE.test(r.installedAt) ? r.installedAt : null;
  if (!version || !installedAt) return null;
  const commit = typeof r.commit === 'string' && COMMIT_RE.test(r.commit) ? r.commit : null;
  return { version, commit, installedAt };
}
