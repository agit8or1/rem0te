import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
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
 */
const MAGIC = Buffer.from('R0ENC1', 'latin1');
const ID_RE = /^[a-z0-9]{20,40}$/;

export class RecordingStore {
  private readonly key: Buffer | null;
  readonly dir: string | null;

  constructor(dir: string | undefined, keyHex: string | undefined) {
    this.dir = dir && path.isAbsolute(dir) ? path.resolve(dir) : null;
    this.key = keyHex && /^[0-9a-fA-F]{64}$/.test(keyHex) ? Buffer.from(keyHex, 'hex') : null;
  }

  static fromEnv(): RecordingStore {
    return new RecordingStore(process.env.SESSION_RECORDING_DIR, process.env.SESSION_RECORDING_KEY);
  }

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
    const out = Buffer.concat([MAGIC, nonce, c.update(body), c.final(), c.getAuthTag()]);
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
    const raw = await fs.readFile(this.file(recordingId, seq, sha256));
    if (raw.length < MAGIC.length + 12 + 16 || !raw.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error('not an encrypted segment');
    const nonce = raw.subarray(MAGIC.length, MAGIC.length + 12);
    const tag = raw.subarray(raw.length - 16);
    const d = createDecipheriv('aes-256-gcm', this.key, nonce, { authTagLength: 16 });
    d.setAAD(this.aad(recordingId, seq, sha256));
    d.setAuthTag(tag);
    const body = Buffer.concat([d.update(raw.subarray(MAGIC.length + 12, raw.length - 16)), d.final()]);
    if (sha256Hex(body) !== sha256) throw new Error('segment does not match its stored sha256');
    return body;
  }

  /** Remove every file of one recording. A recording with no directory is already gone. */
  async remove(recordingId: string): Promise<void> {
    if (!this.dir || !ID_RE.test(recordingId)) throw new Error('bad recording path');
    await fs.rm(path.join(this.dir, recordingId), { recursive: true, force: true });
  }
}
