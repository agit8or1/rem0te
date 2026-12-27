import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { promises as fs } from 'node:fs';
import * as path from 'node:path';
import { sha256Hex } from './recording-format';

/**
 * Where segments are kept (0.262, §265): files under SESSION_RECORDING_DIR,
 * one directory per recording, each segment encrypted with AES-256-GCM under
 * SESSION_RECORDING_KEY (checked by config/secret-rules.ts at boot).
 *
 *   <dir>/<recordingId>/<seq>-<sha256 first 16>.seg = "R0ENC1" · nonce (12) · ciphertext · tag (16)
 *
 * The associated data is "<recordingId>:<seq>:<sha256>", so a file moved to
 * another recording or position, or swapped for another segment, does not
 * decrypt. Reading checks the plaintext's sha256 against the stored one as
 * well. Nothing here decides anything: SessionRecordingsService does.
 *
 * Unconfigured (either variable unset) means unavailable: the portal then
 * asks no computer to record, and says why on the settings card.
 *
 * 0.302 (rec.key-rotation): the key can be changed without losing
 * recordings. A segment written from 0.302 names its key:
 *
 *   "R0ENC2" · key id (8) · nonce (12) · ciphertext · tag (16)
 *
 * where the key id is the first 8 bytes of sha256("rem0te session-recording
 * key id v1\n" · key) — it identifies a key without revealing it. Reading
 * picks the key by that id: SESSION_RECORDING_KEY, or one of the keys in
 * SESSION_RECORDING_KEY_PREVIOUS (comma-separated). An R0ENC1 file (0.262–
 * 0.301) names no key and is tried under the current key, then each previous
 * one. rewrap() re-encrypts one segment under the current key (atomically, as
 * write does); scripts/session-recording-rekey.mjs walks every stored
 * segment, after which the previous keys can be removed from api.env. The
 * associated data is unchanged, so a file still cannot move between
 * recordings or positions.
 */
const MAGIC_V1 = Buffer.from('R0ENC1', 'latin1');
const MAGIC = Buffer.from('R0ENC2', 'latin1');
const KEY_ID_BYTES = 8;
const ID_RE = /^[a-z0-9]{20,40}$/;
const HEX_KEY = /^[0-9a-fA-F]{64}$/;

/** The id a key is named by in a segment's header: never the key, and not reversible to it. */
export function recordingKeyId(key: Buffer): string {
  return createHash('sha256').update('rem0te session-recording key id v1\n').update(key).digest().subarray(0, KEY_ID_BYTES).toString('hex');
}

/** The previous keys as configured: comma-separated 64-hex values; anything else is ignored (secret-rules.ts refuses it at boot). */
export function parsePreviousKeys(v: string | undefined): Buffer[] {
  return (v ?? '').split(',').map((x) => x.trim()).filter((x) => HEX_KEY.test(x)).map((x) => Buffer.from(x, 'hex'));
}

/** Which key a segment file is sealed under: its key id, 'legacy' (R0ENC1, no id), or null when it is not a segment. */
export function segmentKeyId(raw: Buffer): string | 'legacy' | null {
  if (raw.length >= MAGIC.length + KEY_ID_BYTES + 12 + 16 && raw.subarray(0, MAGIC.length).equals(MAGIC)) return raw.subarray(MAGIC.length, MAGIC.length + KEY_ID_BYTES).toString('hex');
  if (raw.length >= MAGIC_V1.length + 12 + 16 && raw.subarray(0, MAGIC_V1.length).equals(MAGIC_V1)) return 'legacy';
  return null;
}

export class RecordingStore {
  private readonly key: Buffer | null;
  private readonly previous: Buffer[];
  readonly dir: string | null;

  constructor(dir: string | undefined, keyHex: string | undefined, previousHex?: string) {
    this.dir = dir && path.isAbsolute(dir) ? path.resolve(dir) : null;
    this.key = keyHex && HEX_KEY.test(keyHex) ? Buffer.from(keyHex, 'hex') : null;
    this.previous = parsePreviousKeys(previousHex).filter((k) => !this.key || !k.equals(this.key));
  }

  static fromEnv(): RecordingStore {
    return new RecordingStore(process.env.SESSION_RECORDING_DIR, process.env.SESSION_RECORDING_KEY, process.env.SESSION_RECORDING_KEY_PREVIOUS);
  }

  /** The current key's id, or null when unconfigured. */
  get currentKeyId(): string | null { return this.key ? recordingKeyId(this.key) : null; }

  /** How many previous keys this server can still read with. */
  get previousKeyCount(): number { return this.previous.length; }

  /** The previous keys' ids (never the keys). */
  get previousKeyIds(): string[] { return this.previous.map(recordingKeyId); }

  /** null when usable; otherwise why not, in words. */
  unavailableReason(): string | null {
    if (!this.dir && !this.key) return 'Session recording storage is not configured on this server (SESSION_RECORDING_DIR and SESSION_RECORDING_KEY).';
    if (!this.dir) return 'SESSION_RECORDING_DIR is not set on this server.';
    if (!this.key) return 'SESSION_RECORDING_KEY is not set on this server.';
    return null;
  }

  get available(): boolean { return this.unavailableReason() === null; }

  /** One file per (seq, sha256): two different bodies offered for one place never overwrite each other. */
  private file(recordingId: string, seq: number, sha256: string): string {
    if (!this.dir || !ID_RE.test(recordingId) || !Number.isInteger(seq) || seq < 0 || !/^[0-9a-f]{64}$/.test(sha256)) throw new Error('bad recording path');
    return path.join(this.dir, recordingId, `${seq}-${sha256.slice(0, 16)}.seg`);
  }

  private aad(recordingId: string, seq: number, sha256: string) {
    return Buffer.from(`${recordingId}:${seq}:${sha256}`, 'utf8');
  }

  /** Encrypt and write one segment: a temporary file, synced, then renamed into place. */
  async write(recordingId: string, seq: number, sha256: string, body: Buffer): Promise<number> {
    if (!this.key) throw new Error('recording storage is not configured');
    const f = this.file(recordingId, seq, sha256);
    await fs.mkdir(path.dirname(f), { recursive: true, mode: 0o700 });
    const nonce = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', this.key, nonce);
    c.setAAD(this.aad(recordingId, seq, sha256));
    const out = Buffer.concat([MAGIC, Buffer.from(recordingKeyId(this.key), 'hex'), nonce, c.update(body), c.final(), c.getAuthTag()]);
    const tmp = `${f}.${randomBytes(4).toString('hex')}.tmp`;
    const h = await fs.open(tmp, 'wx', 0o600);
    try {
      await h.writeFile(out);
      await h.sync();
    } finally {
      await h.close();
    }
    await fs.rename(tmp, f);
    return out.length;
  }

  /** Read and decrypt one segment; refuses one that fails authentication or its sha256. */
  async read(recordingId: string, seq: number, sha256: string): Promise<Buffer> {
    if (!this.key) throw new Error('recording storage is not configured');
    return this.open(await fs.readFile(this.file(recordingId, seq, sha256)), recordingId, seq, sha256);
  }

  /** The keys a file may be sealed under, in the order to try them. */
  private candidates(id: string | 'legacy'): Buffer[] {
    const all = [this.key!, ...this.previous];
    if (id === 'legacy') return all;
    const k = all.find((x) => recordingKeyId(x) === id);
    if (!k) throw new Error(`segment is sealed under a key this server does not hold (key id ${id})`);
    return [k];
  }

  private open(raw: Buffer, recordingId: string, seq: number, sha256: string): Buffer {
    const id = segmentKeyId(raw);
    if (id === null) throw new Error('not an encrypted segment');
    const head = id === 'legacy' ? MAGIC_V1.length : MAGIC.length + KEY_ID_BYTES;
    const nonce = raw.subarray(head, head + 12);
    const tag = raw.subarray(raw.length - 16);
    for (const key of this.candidates(id)) {
      let body: Buffer;
      try {
        const d = createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
        d.setAAD(this.aad(recordingId, seq, sha256));
        d.setAuthTag(tag);
        body = Buffer.concat([d.update(raw.subarray(head + 12, raw.length - 16)), d.final()]);
      } catch { continue; }
      if (sha256Hex(body) !== sha256) throw new Error('segment does not match its stored sha256');
      return body;
    }
    throw new Error('segment does not authenticate under any configured key');
  }

  /**
   * Which key one stored segment is sealed under: 'current', 'previous' (a configured previous key, or an
   * R0ENC1 file, whose key is unknown until it is read), 'unknown' (a key this server does not hold),
   * 'missing' (no file) or 'invalid'.
   */
  async keyState(recordingId: string, seq: number, sha256: string): Promise<'current' | 'previous' | 'unknown' | 'missing' | 'invalid'> {
    if (!this.key) throw new Error('recording storage is not configured');
    let raw: Buffer;
    try { raw = await fs.readFile(this.file(recordingId, seq, sha256)); } catch (e) { if ((e as NodeJS.ErrnoException).code === 'ENOENT') return 'missing'; throw e; }
    const id = segmentKeyId(raw);
    if (id === null) return 'invalid';
    if (id === 'legacy') return 'previous';
    if (id === recordingKeyId(this.key)) return 'current';
    return this.previous.some((k) => recordingKeyId(k) === id) ? 'previous' : 'unknown';
  }

  /** The key id a stored segment's header names; null for an R0ENC1 file or anything else. */
  async headerKeyId(recordingId: string, seq: number, sha256: string): Promise<string | null> {
    const id = segmentKeyId(await fs.readFile(this.file(recordingId, seq, sha256)));
    return id === 'legacy' ? null : id;
  }

  /**
   * Re-encrypt one segment under the current key, if it is not already: read and authenticate it under
   * whichever key it names (or, for R0ENC1, whichever opens it), then write it as write() does (a
   * temporary file, synced, renamed over the old one). Returns whether the file changed.
   */
  async rewrap(recordingId: string, seq: number, sha256: string): Promise<boolean> {
    if (!this.key) throw new Error('recording storage is not configured');
    const raw = await fs.readFile(this.file(recordingId, seq, sha256));
    if (segmentKeyId(raw) === recordingKeyId(this.key)) return false;
    const body = this.open(raw, recordingId, seq, sha256);
    await this.write(recordingId, seq, sha256, body);
    return true;
  }

  /** Remove every file of one recording. A recording with no directory is already gone. */
  async remove(recordingId: string): Promise<void> {
    if (!this.dir || !ID_RE.test(recordingId)) throw new Error('bad recording path');
    await fs.rm(path.join(this.dir, recordingId), { recursive: true, force: true });
  }
}
