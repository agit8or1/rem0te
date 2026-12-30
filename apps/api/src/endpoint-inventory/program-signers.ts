/**
 * Program signers (0.311, §315, sec.application-control-inventory-rules).
 *
 * The Windows inventory pass reads, for at most 30 installed programs whose
 * uninstall entry names an .exe under Program Files, the Authenticode status
 * and signer subject, the file's SHA-256 and, where the AppLocker module is
 * present, the fully qualified binary name and Authenticode hash AppLocker
 * matches (windows-script.ts, the guarded program-signer block). This keeps
 * exactly those fields, each in its own charset, from whatever arrives.
 * Pure: nothing but this file.
 */

export const PROGRAM_SIGNERS_MAX = 30;
export const SIGNATURE_STATUSES = ['Valid', 'NotSigned', 'HashMismatch', 'NotTrusted', 'NotSupportedFileFormat', 'UnknownError', 'Incompatible'] as const;
export type SignatureStatus = (typeof SIGNATURE_STATUSES)[number];

export interface ProgramSigner {
  program: string | null;
  file: string;
  size: number | null;
  status: SignatureStatus | null;
  subject: string | null;
  sha256: string | null;
  appLockerPublisher: string | null;
  authenticodeSha256: string | null;
}

function text(v: unknown, max: number): string | null {
  if (typeof v !== 'string') return null;
  // eslint-disable-next-line no-control-regex -- control characters are exactly what is removed
  const t = v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
  return t ? t.slice(0, max) : null;
}

/** The agent's list, kept to its fields; undefined when it sent none (the stored list stays). */
export function sanitizeProgramSigners(v: unknown): ProgramSigner[] | undefined {
  if (!Array.isArray(v)) return undefined;
  const out: ProgramSigner[] = [];
  const seen = new Set<string>();
  for (const x of v.slice(0, PROGRAM_SIGNERS_MAX * 2)) {
    const o = (x ?? {}) as Record<string, unknown>;
    const file = text(o.file, 128);
    if (!file || !/\.exe$/i.test(file)) continue;
    const sha256 = typeof o.sha256 === 'string' && /^[0-9A-F]{64}$/.test(o.sha256) ? o.sha256 : null;
    const key = `${file.toLowerCase()}|${sha256 ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      program: text(o.program, 200),
      file,
      size: typeof o.size === 'number' && Number.isFinite(o.size) && o.size >= 0 && o.size <= 104_857_600 ? Math.floor(o.size) : null,
      status: typeof o.status === 'string' && (SIGNATURE_STATUSES as readonly string[]).includes(o.status) ? (o.status as SignatureStatus) : null,
      subject: text(o.subject, 512),
      sha256,
      appLockerPublisher: text(o.appLockerPublisher, 700),
      authenticodeSha256: typeof o.authenticodeSha256 === 'string' && /^0x[0-9A-F]{64}$/.test(o.authenticodeSha256) ? o.authenticodeSha256 : null,
    });
    if (out.length >= PROGRAM_SIGNERS_MAX) break;
  }
  return out;
}
