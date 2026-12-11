/**
 * Install detection (0.172, §162, roadmap ai.install-detection): a closed,
 * versioned list of known installer and software signatures, and the one
 * function that matches them against data Rem0te already holds.
 *
 * The owner's directive: opt-in and off by default; known software and
 * process signatures only; no content collection; no new agent collection;
 * no automatic execution, removal or policy change; observations only, shown
 * as suggestions. So:
 *
 *   - What is matched is a process NAME from the stored process snapshot
 *     (§50; names, never paths or command lines, procRow already drops them),
 *     a program NAME from the stored software inventory, and a software
 *     "added" line of the inventory change history. Nothing else is read.
 *   - Matching is exact and deterministic: a process name equal to one of
 *     the signature's names, with or without its ".exe" (Windows reports
 *     the name without it); a program name equal to one of its names or
 *     starting with one followed by a space. No pattern from outside this
 *     file, no fuzzy match, and no AI call: the "AI" in the roadmap item is
 *     a signature match, and nothing here or in the service reaches a
 *     provider (§41's ai/client.ts is not imported).
 *   - An observation carries the signature's own id and label, where it was
 *     seen and when. The device's own text is never returned.
 *
 * Pure: no imports, no clock (the time is passed in).
 */

/** Bumped whenever SIGNATURES changes; shown beside every observation. */
export const SIGNATURES_VERSION = 1;

export const CATEGORIES = ['installer', 'servicing', 'package_manager', 'remote_access'] as const;
export type SignatureCategory = (typeof CATEGORIES)[number];

export const SOURCES = ['process_snapshot', 'software_inventory', 'software_change'] as const;
export type ObservationSource = (typeof SOURCES)[number];

export interface Signature {
  id: string;
  label: string;
  category: SignatureCategory;
  /** Exact process names, lower case, as the process snapshot stores them. */
  processes: readonly string[];
  /** Program names, lower case: equal, or followed by a space (a version or edition). */
  programs: readonly string[];
}

/**
 * The list. Deliberately short and specific: a generic name (setup.exe,
 * install.exe, update.exe) says nothing about what is being installed and
 * would be a guess, so none is here.
 */
export const SIGNATURES: readonly Signature[] = [
  { id: 'win.msiexec', label: 'Windows Installer (msiexec)', category: 'installer', processes: ['msiexec.exe'], programs: [] },
  { id: 'win.winget', label: 'Windows Package Manager (winget)', category: 'package_manager', processes: ['winget.exe', 'windowspackagemanagerserver.exe'], programs: [] },
  { id: 'win.chocolatey', label: 'Chocolatey', category: 'package_manager', processes: ['choco.exe'], programs: ['chocolatey'] },
  { id: 'win.ninite', label: 'Ninite', category: 'installer', processes: ['ninite.exe'], programs: [] },
  { id: 'win.trustedinstaller', label: 'Windows Modules Installer (servicing)', category: 'servicing', processes: ['trustedinstaller.exe', 'tiworker.exe'], programs: [] },
  { id: 'win.feature-update', label: 'Windows feature update setup', category: 'servicing', processes: ['setuphost.exe', 'windowsupdatebox.exe'], programs: [] },
  { id: 'win.dism', label: 'Deployment Image Servicing (DISM)', category: 'servicing', processes: ['dismhost.exe'], programs: [] },
  { id: 'ra.anydesk', label: 'AnyDesk', category: 'remote_access', processes: ['anydesk.exe'], programs: ['anydesk'] },
  { id: 'ra.teamviewer', label: 'TeamViewer', category: 'remote_access', processes: ['teamviewer.exe', 'teamviewer_service.exe'], programs: ['teamviewer'] },
  { id: 'ra.screenconnect', label: 'ScreenConnect (ConnectWise Control)', category: 'remote_access', processes: ['screenconnect.clientservice.exe', 'screenconnect.windowsclient.exe'], programs: ['screenconnect client', 'connectwise control client'] },
  { id: 'ra.splashtop', label: 'Splashtop Streamer', category: 'remote_access', processes: ['srservice.exe', 'srstreamer.exe'], programs: ['splashtop streamer'] },
  { id: 'ra.logmein', label: 'LogMeIn', category: 'remote_access', processes: ['logmein.exe', 'lmiguardiansvc.exe'], programs: ['logmein'] },
  { id: 'ra.ultravnc', label: 'UltraVNC', category: 'remote_access', processes: ['winvnc.exe'], programs: ['ultravnc'] },
  { id: 'ra.tightvnc', label: 'TightVNC', category: 'remote_access', processes: ['tvnserver.exe'], programs: ['tightvnc'] },
] as const;

/** A process snapshot older than this is shown as not current: it says what was running then, not now. */
export const PROCESS_FRESH_MS = 24 * 3_600_000;
/** How far back the change history is read for a program that was added. */
export const CHANGE_WINDOW_DAYS = 30;
/** The most observations one device answers with. */
export const MAX_OBSERVATIONS = 50;

const SUGGESTION: Record<SignatureCategory, Record<ObservationSource, string>> = {
  installer: {
    process_snapshot: 'Something was being installed when the process list was taken. If nobody planned a change, look at the Software tab and the change history.',
    software_inventory: 'An installer tool is installed. Check that it is expected.',
    software_change: 'An installer tool was added. Check that it is expected.',
  },
  servicing: {
    process_snapshot: 'Windows was installing updates or components when the process list was taken. A restart may follow; the Patches tab says whether one is pending.',
    software_inventory: 'Windows servicing is present.',
    software_change: 'A Windows servicing component was added.',
  },
  package_manager: {
    process_snapshot: 'A package manager was running when the process list was taken: software may have been installed or updated outside Rem0te.',
    software_inventory: 'A package manager is installed: software can be installed outside Rem0te. Check that it is expected.',
    software_change: 'A package manager was added: software can now be installed outside Rem0te. Check that it is expected.',
  },
  remote_access: {
    process_snapshot: 'A remote access tool other than RustDesk was running. If it is not one your customer uses, review it. Rem0te does not stop or remove it.',
    software_inventory: 'A remote access tool other than RustDesk is installed. If it is not expected, review it. Rem0te does not remove it.',
    software_change: 'A remote access tool other than RustDesk was installed recently. If nobody expected it, review it. Rem0te does not remove it.',
  },
};

export interface InstallObservation {
  signatureId: string;
  label: string;
  category: SignatureCategory;
  source: ObservationSource;
  /** When the evidence was recorded (the snapshot, the inventory pass or the change). */
  seenAt: string | null;
  /** A process snapshot past PROCESS_FRESH_MS, or evidence with no time: not current. */
  current: boolean;
  suggestion: string;
}

export interface DetectInput {
  processes: { names: readonly string[]; at: number | null } | null;
  software: { names: readonly string[]; at: number | null } | null;
  changes: readonly { subject: string; at: number }[];
}

const lc = (s: unknown) => (typeof s === 'string' ? s.trim().toLowerCase() : '');
const programMatch = (name: string, p: string) => name === p || name.startsWith(`${p} `);

/** The one matcher. Deterministic: the same input gives the same answer, in SIGNATURES' order. */
export function detectInstallActivity(input: DetectInput, now: number): InstallObservation[] {
  const out: InstallObservation[] = [];
  // Windows reports a process by its image name without the extension
  // (Get-Process's ProcessName: "msiexec", "ScreenConnect.ClientService"),
  // which is what the agent's snapshot stores; the signatures name the image
  // file ("msiexec.exe"). So a name is also read with ".exe" added, unless it
  // already ends in it. Still exact: "notmsiexec" and "msiexec.exe.bak" match
  // nothing (0.181, found writing the Windows lab).
  const procs = new Set((input.processes?.names ?? []).map(lc).filter(Boolean).flatMap((n) => (n.endsWith('.exe') ? [n] : [n, `${n}.exe`])));
  const progs = (input.software?.names ?? []).map(lc);
  const changes = input.changes.map((c) => ({ name: lc(c.subject), at: c.at }));
  const iso = (t: number | null) => (t === null ? null : new Date(t).toISOString());
  const push = (s: Signature, source: ObservationSource, at: number | null, current: boolean) =>
    out.push({ signatureId: s.id, label: s.label, category: s.category, source, seenAt: iso(at), current, suggestion: SUGGESTION[s.category][source] });
  for (const s of SIGNATURES) {
    if (input.processes && s.processes.some((p) => procs.has(p))) {
      const at = input.processes.at;
      push(s, 'process_snapshot', at, at !== null && now - at <= PROCESS_FRESH_MS);
    }
    const added = changes.filter((c) => s.programs.some((p) => programMatch(c.name, p))).sort((a, b) => b.at - a.at)[0];
    if (added) push(s, 'software_change', added.at, true);
    else if (input.software && progs.some((n) => s.programs.some((p) => programMatch(n, p)))) push(s, 'software_inventory', input.software.at, input.software.at !== null);
  }
  return out.slice(0, MAX_OBSERVATIONS);
}
