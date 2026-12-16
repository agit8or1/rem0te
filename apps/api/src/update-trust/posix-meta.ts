/**
 * 0.204 (sec.posix-install-trust, §197): the signed metadata in a form a
 * POSIX shell can verify.
 *
 * A TUF signature covers the canonical JSON (OLPC, as go-securesystemslib's
 * cjson writes it) of a metadata file's "signed" object, not the file's own
 * bytes. A shell cannot compute that, so the portal serves it alongside the
 * signatures, for the verifying bootstrap (tools/posix-installer/
 * rem0te-install-verified.sh):
 *
 *   GET /public/updates/posix/<stem>.signed   the canonical bytes
 *   GET /public/updates/posix/<stem>.sigs     "keyid sig" lines
 *
 * Nothing here is trusted by anyone. The bootstrap checks the signatures
 * over exactly these bytes with keys from a root it pinned itself, so bytes
 * the portal got wrong (or changed) fail verification and nothing runs. The
 * encoding must therefore match cjson byte for byte, which the e2e proves
 * against a repository the Go release tool signed.
 *
 * Pure: no import, no I/O.
 */

/** Which metadata files have a POSIX view, and the repository file each reads. */
export const POSIX_META_RE = /^(?:([1-9][0-9]{0,6})\.root|timestamp|([1-9][0-9]{0,6})\.snapshot|([1-9][0-9]{0,6})\.targets)\.(signed|sigs)$/;

export function posixMetaSource(file: string): { metadataFile: string; part: 'signed' | 'sigs' } | null {
  const m = POSIX_META_RE.exec(file);
  if (!m) return null;
  const stem = file.slice(0, file.lastIndexOf('.'));
  return { metadataFile: `${stem}.json`, part: m[4] as 'signed' | 'sigs' };
}

/**
 * OLPC canonical JSON, as go-securesystemslib's cjson.EncodeCanonical writes
 * it: object keys sorted by their bytes, no whitespace, strings with only
 * `\` and `"` escaped, integers only. Anything else throws.
 */
export function canonicalJson(v: unknown): string {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('canonical JSON has integers only');
    return String(v);
  }
  if (typeof v === 'string') return `"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  if (typeof v === 'object') {
    const o = v as Record<string, unknown>;
    const keys = Object.keys(o).sort((a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')));
    return `{${keys.map((k) => `${canonicalJson(k)}:${canonicalJson(o[k])}`).join(',')}}`;
  }
  throw new Error(`canonical JSON cannot hold a ${typeof v}`);
}

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;

/**
 * The two views of one metadata file's text. Null when it is not a signed
 * metadata document of the expected shape: the bootstrap then gets a 404 and
 * stops, which is all a malformed file could ever earn it.
 */
export function posixMetaParts(raw: string): { signed: Buffer; sigs: string } | null {
  let doc: unknown;
  try { doc = JSON.parse(raw); } catch { return null; }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return null;
  const { signed, signatures } = doc as { signed?: unknown; signatures?: unknown };
  if (!signed || typeof signed !== 'object' || Array.isArray(signed) || !Array.isArray(signatures) || signatures.length > 32) return null;
  let body: string;
  try { body = canonicalJson(signed); } catch { return null; }
  const lines: string[] = [];
  for (const s of signatures) {
    const { keyid, sig } = (s ?? {}) as { keyid?: unknown; sig?: unknown };
    if (typeof keyid === 'string' && typeof sig === 'string' && HEX64.test(keyid) && HEX128.test(sig)) lines.push(`${keyid} ${sig}`);
  }
  return { signed: Buffer.from(body, 'utf8'), sigs: lines.length ? `${lines.join('\n')}\n` : '' };
}
