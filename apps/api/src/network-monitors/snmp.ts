/**
 * 0.270 (§273, mon.snmp-network): a minimal SNMP GET client, v2c and v3 (USM).
 *
 * Written here rather than taken from a package: it is one request type (GET
 * of a few named OIDs), the owner's policy avoids new third-party
 * dependencies, and the npm SNMP clients pull in more than this needs. The
 * codec is pure (unit-network-monitors.mjs tests it against RFC 3414's key
 * localisation vectors and hand-assembled packets); snmpGet is the only
 * function here that touches the network, and it sends only to the address
 * it is given, which the caller has already judged (net-guard.ts).
 *
 * v3 supports authNoPriv and authPriv with HMAC-SHA-1-96 (RFC 3414) or
 * HMAC-SHA-256-192 (RFC 7860) and AES-128-CFB (RFC 3826). MD5 and DES are not
 * offered: both are broken, and a monitor that needs them should use v2c on
 * a management network instead, knowingly. noAuthNoPriv v3 is refused too:
 * it is v2c without even a community.
 *
 * Secrets: the community and the v3 passphrases arrive here as arguments,
 * are used to build keys and packets, and are never logged, returned or put
 * in an error message.
 */
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomInt, timingSafeEqual } from 'crypto';
import * as dgram from 'dgram';
import { isIP } from 'net';

// ── BER ───────────────────────────────────────────────────────────────────────

export const T = {
  INTEGER: 0x02, OCTETS: 0x04, NULL: 0x05, OID: 0x06, SEQUENCE: 0x30,
  IPADDRESS: 0x40, COUNTER32: 0x41, GAUGE32: 0x42, TIMETICKS: 0x43, OPAQUE: 0x44, COUNTER64: 0x46,
  NO_SUCH_OBJECT: 0x80, NO_SUCH_INSTANCE: 0x81, END_OF_MIB_VIEW: 0x82,
  GET: 0xa0, RESPONSE: 0xa2, REPORT: 0xa8,
} as const;

export class SnmpError extends Error {
  constructor(readonly code: string, message: string) { super(message); this.name = 'SnmpError'; }
}
const malformed = (what: string) => new SnmpError('malformed', `Malformed SNMP answer (${what}).`);

function len(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const b: number[] = [];
  for (let x = n; x > 0; x = Math.floor(x / 256)) b.unshift(x & 0xff);
  return Buffer.from([0x80 | b.length, ...b]);
}
export function tlv(tag: number, value: Buffer): Buffer { return Buffer.concat([Buffer.from([tag]), len(value.length), value]); }
export function seq(...parts: Buffer[]): Buffer { return tlv(T.SEQUENCE, Buffer.concat(parts)); }
export function int(n: number): Buffer {
  if (!Number.isSafeInteger(n)) throw new RangeError('integer');
  const b: number[] = [];
  let x = BigInt(n);
  for (;;) {
    b.unshift(Number(x & 0xffn));
    const rest = x >> 8n;
    // Stop when the remaining bits are pure sign extension of the byte just written.
    if ((rest === 0n && (b[0] & 0x80) === 0) || (rest === -1n && (b[0] & 0x80) !== 0)) break;
    x = rest;
  }
  return tlv(T.INTEGER, Buffer.from(b));
}
export function octets(v: Buffer | string): Buffer { return tlv(T.OCTETS, typeof v === 'string' ? Buffer.from(v, 'utf8') : v); }
export const NULL = Buffer.from([T.NULL, 0]);

/** A numeric OID: 2 to 128 arcs, the first 0–2, each a decimal without a leading zero, at most 10 digits. Checked arc by arc (no nested-quantifier regex). */
export function isOid(s: unknown): s is string {
  if (typeof s !== 'string' || s.length > 1400) return false;
  const arcs = s.split('.');
  return arcs.length >= 2 && arcs.length <= 128 && /^[0-2]$/.test(arcs[0]) && arcs.every((a) => /^(0|[1-9][0-9]{0,9})$/.test(a));
}
export function oid(s: string): Buffer {
  if (!isOid(s)) throw new RangeError('oid');
  const arcs = s.split('.').map(Number);
  if (arcs[0] < 2 && arcs[1] > 39) throw new RangeError('oid');
  const out: number[] = [arcs[0] * 40 + arcs[1]];
  for (const a of arcs.slice(2)) {
    if (a > 0xffffffff) throw new RangeError('oid');
    const g: number[] = [a & 0x7f];
    for (let x = Math.floor(a / 128); x > 0; x = Math.floor(x / 128)) g.unshift((x & 0x7f) | 0x80);
    out.push(...g);
  }
  return tlv(T.OID, Buffer.from(out));
}

export interface Node { tag: number; start: number; end: number; value: Buffer; /** offset of the value's first byte in the buffer read */ at: number }

/** Read one TLV at `off`. Throws on anything that does not fit. */
export function read(buf: Buffer, off: number): Node {
  if (off + 2 > buf.length) throw malformed('short');
  const tag = buf[off];
  let l = buf[off + 1];
  let p = off + 2;
  if (l & 0x80) {
    const n = l & 0x7f;
    if (n === 0 || n > 3 || p + n > buf.length) throw malformed('length');
    l = 0;
    for (let i = 0; i < n; i++) l = l * 256 + buf[p + i];
    p += n;
  }
  if (p + l > buf.length) throw malformed('overrun');
  return { tag, start: off, end: p + l, value: buf.subarray(p, p + l), at: p };
}
/** The children of a constructed node. */
export function children(buf: Buffer, n: Node): Node[] {
  const out: Node[] = [];
  for (let p = n.at; p < n.end;) {
    const c = read(buf, p);
    if (c.end > n.end) throw malformed('child');
    out.push(c); p = c.end;
    if (out.length > 256) throw malformed('too many');
  }
  return out;
}
export function readInt(n: Node): number {
  if (n.tag !== T.INTEGER || n.value.length < 1 || n.value.length > 6) throw malformed('integer');
  let x = (n.value[0] & 0x80) ? -1n : 0n;
  for (const b of n.value) x = (x << 8n) | BigInt(b);
  return Number(BigInt.asIntN(n.value.length * 8, x));
}
function readUnsigned(n: Node, maxBytes: number): number | string {
  if (n.value.length < 1 || n.value.length > maxBytes) throw malformed('unsigned');
  let x = 0n;
  for (const b of n.value) x = (x << 8n) | BigInt(b);
  return x <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(x) : x.toString();
}
export function readOid(n: Node): string {
  if (n.tag !== T.OID || n.value.length < 1 || n.value.length > 256) throw malformed('oid');
  const first = n.value[0];
  const arcs = first < 80 ? [Math.floor(first / 40), first % 40] : [2, first - 80];
  let x = 0;
  for (const b of n.value.subarray(1)) {
    x = x * 128 + (b & 0x7f);
    if (x > 0xffffffff) throw malformed('oid arc');
    if (!(b & 0x80)) { arcs.push(x); x = 0; }
  }
  return arcs.join('.');
}

/** A value as the console shows it and a threshold reads it. */
export type SnmpValue = { type: 'integer' | 'string' | 'hex' | 'oid' | 'ip' | 'counter' | 'gauge' | 'timeticks' | 'counter64' | 'null' | 'opaque' | 'missing'; value: number | string | null };

const PRINTABLE = /^[\t\n\r\x20-\x7e\u00a0-\uffff]*$/u;
export function readValue(n: Node): SnmpValue {
  switch (n.tag) {
    case T.INTEGER: return { type: 'integer', value: readInt(n) };
    case T.OCTETS: {
      const s = n.value.toString('utf8');
      return PRINTABLE.test(s) && Buffer.from(s, 'utf8').equals(n.value) ? { type: 'string', value: s.slice(0, 512) } : { type: 'hex', value: n.value.subarray(0, 256).toString('hex') };
    }
    case T.NULL: return { type: 'null', value: null };
    case T.OID: return { type: 'oid', value: readOid(n) };
    case T.IPADDRESS: if (n.value.length !== 4) throw malformed('ip'); return { type: 'ip', value: [...n.value].join('.') };
    case T.COUNTER32: return { type: 'counter', value: readUnsigned(n, 5) };
    case T.GAUGE32: return { type: 'gauge', value: readUnsigned(n, 5) };
    case T.TIMETICKS: return { type: 'timeticks', value: readUnsigned(n, 5) };
    case T.COUNTER64: return { type: 'counter64', value: readUnsigned(n, 9) };
    case T.OPAQUE: return { type: 'opaque', value: n.value.subarray(0, 256).toString('hex') };
    case T.NO_SUCH_OBJECT: case T.NO_SUCH_INSTANCE: case T.END_OF_MIB_VIEW: return { type: 'missing', value: null };
    default: throw malformed('value type');
  }
}

// ── PDUs ──────────────────────────────────────────────────────────────────────

export function getPdu(requestId: number, oids: readonly string[]): Buffer {
  return tlv(T.GET, Buffer.concat([int(requestId), int(0), int(0), seq(...oids.map((o) => seq(oid(o), NULL)))]));
}

export interface PduResult { type: number; requestId: number; errorStatus: number; errorIndex: number; varbinds: { oid: string; value: SnmpValue }[] }
export function parsePdu(buf: Buffer, n: Node): PduResult {
  if (n.tag !== T.RESPONSE && n.tag !== T.REPORT) throw malformed('pdu type');
  const [rid, es, ei, vbs] = children(buf, n);
  if (!vbs || vbs.tag !== T.SEQUENCE) throw malformed('pdu');
  const varbinds = children(buf, vbs).map((vb) => {
    const [o, v] = children(buf, vb);
    if (!o || !v) throw malformed('varbind');
    return { oid: readOid(o), value: readValue(v) };
  });
  return { type: n.tag, requestId: readInt(rid), errorStatus: readInt(es), errorIndex: readInt(ei), varbinds };
}

/** v2c: SEQUENCE { version 1, community, GetRequest }. */
export function v2cGet(community: string, requestId: number, oids: readonly string[]): Buffer {
  return seq(int(1), octets(community), getPdu(requestId, oids));
}
export function parseV2c(buf: Buffer): PduResult & { community: string } {
  const top = read(buf, 0);
  if (top.tag !== T.SEQUENCE || top.end !== buf.length) throw malformed('message');
  const [ver, comm, pdu] = children(buf, top);
  if (!pdu || readInt(ver) !== 1 || comm.tag !== T.OCTETS) throw malformed('v2c header');
  return { ...parsePdu(buf, pdu), community: comm.value.toString('utf8') };
}

// ── USM (RFC 3414, RFC 7860, RFC 3826) ───────────────────────────────────────

export type AuthProtocol = 'sha1' | 'sha256';
export const AUTH_PARAMS_LEN: Record<AuthProtocol, number> = { sha1: 12, sha256: 24 };
const HASH: Record<AuthProtocol, string> = { sha1: 'sha1', sha256: 'sha256' };

/** RFC 3414 A.2: the passphrase stretched over 1 MiB, hashed. */
export function passwordToKey(password: string, proto: AuthProtocol): Buffer {
  const pw = Buffer.from(password, 'utf8');
  if (!pw.length) throw new SnmpError('config', 'An SNMP v3 passphrase is empty.');
  const h = createHash(HASH[proto]);
  const chunk = Buffer.alloc(64);
  let p = 0;
  for (let count = 0; count < 1048576; count += 64) {
    for (let i = 0; i < 64; i++) chunk[i] = pw[p++ % pw.length];
    h.update(chunk);
  }
  return h.digest();
}
/** RFC 3414 A.2: Kul = H(Ku || engineID || Ku). */
export function localizeKey(ku: Buffer, engineId: Buffer, proto: AuthProtocol): Buffer {
  return createHash(HASH[proto]).update(Buffer.concat([ku, engineId, ku])).digest();
}
export function hmac(proto: AuthProtocol, key: Buffer, msg: Buffer): Buffer {
  return createHmac(HASH[proto], key).update(msg).digest().subarray(0, AUTH_PARAMS_LEN[proto]);
}
/** RFC 3826: AES-128-CFB, IV = boots (32 bits) || time (32 bits) || salt (64 bits). */
function aesIv(boots: number, time: number, salt: Buffer): Buffer {
  const iv = Buffer.alloc(16);
  iv.writeUInt32BE(boots >>> 0, 0); iv.writeUInt32BE(time >>> 0, 4); salt.copy(iv, 8);
  return iv;
}
export function aesEncrypt(privKey: Buffer, boots: number, time: number, salt: Buffer, plain: Buffer): Buffer {
  const c = createCipheriv('aes-128-cfb', privKey.subarray(0, 16), aesIv(boots, time, salt));
  return Buffer.concat([c.update(plain), c.final()]);
}
export function aesDecrypt(privKey: Buffer, boots: number, time: number, salt: Buffer, enc: Buffer): Buffer {
  const d = createDecipheriv('aes-128-cfb', privKey.subarray(0, 16), aesIv(boots, time, salt));
  return Buffer.concat([d.update(enc), d.final()]);
}

export interface V3Security { user: string; auth: AuthProtocol; authKey: string; priv: 'aes128' | null; privKey: string | null }
export interface Engine { id: Buffer; boots: number; time: number }

const FLAG_AUTH = 0x01, FLAG_PRIV = 0x02, FLAG_REPORTABLE = 0x04;

function secParams(engine: Engine | null, user: string, auth: Buffer, priv: Buffer): Buffer {
  return seq(octets(engine?.id ?? Buffer.alloc(0)), int(engine?.boots ?? 0), int(engine?.time ?? 0), octets(user), octets(auth), octets(priv));
}

/** The discovery probe: no user, no engine, reportable, an empty GET. */
export function v3Discovery(msgId: number, requestId: number): Buffer {
  const scoped = seq(octets(Buffer.alloc(0)), octets(Buffer.alloc(0)), getPdu(requestId, []));
  return seq(int(3), seq(int(msgId), int(65507), octets(Buffer.from([FLAG_REPORTABLE])), int(3)), octets(secParams(null, '', Buffer.alloc(0), Buffer.alloc(0))), scoped);
}

export interface Keys { auth: Buffer; priv: Buffer | null }
export function keysFor(sec: V3Security, engineId: Buffer): Keys {
  const auth = localizeKey(passwordToKey(sec.authKey, sec.auth), engineId, sec.auth);
  const priv = sec.priv && sec.privKey ? localizeKey(passwordToKey(sec.privKey, sec.auth), engineId, sec.auth) : null;
  return { auth, priv };
}

/** An authenticated (and, with a priv key, encrypted) GET. `salt` is 8 bytes. */
export function v3Get(sec: V3Security, keys: Keys, engine: Engine, msgId: number, requestId: number, oids: readonly string[], salt: Buffer): Buffer {
  const scoped = seq(octets(engine.id), octets(Buffer.alloc(0)), getPdu(requestId, oids));
  const priv = !!keys.priv;
  const data = priv ? octets(aesEncrypt(keys.priv!, engine.boots, engine.time, salt, scoped)) : scoped;
  // A random placeholder marks where the digest goes; it is zeroed before the MAC is taken.
  const mark = randomBytes(AUTH_PARAMS_LEN[sec.auth]);
  const flags = FLAG_AUTH | (priv ? FLAG_PRIV : 0) | FLAG_REPORTABLE;
  const msg = seq(int(3), seq(int(msgId), int(65507), octets(Buffer.from([flags])), int(3)), octets(secParams(engine, sec.user, mark, priv ? salt : Buffer.alloc(0))), data);
  const at = msg.indexOf(mark);
  if (at < 0 || msg.indexOf(mark, at + 1) >= 0) throw new SnmpError('internal', 'Could not place the SNMP digest.');
  msg.fill(0, at, at + mark.length);
  hmac(sec.auth, keys.auth, msg).copy(msg, at);
  return msg;
}

export interface V3Parsed {
  msgId: number; flags: number; engine: Engine; user: string;
  authParams: Buffer; authAt: number; privParams: Buffer;
  /** The scoped PDU's bytes if plain; the ciphertext if encrypted. */
  data: Buffer; encrypted: boolean;
}
export function parseV3(buf: Buffer): V3Parsed {
  const top = read(buf, 0);
  if (top.tag !== T.SEQUENCE || top.end !== buf.length) throw malformed('message');
  const [ver, global, sp, data] = children(buf, top);
  if (!data || readInt(ver) !== 3) throw malformed('v3 header');
  const [mid, , fl, model] = children(buf, global);
  if (!model || fl.tag !== T.OCTETS || fl.value.length !== 1 || readInt(model) !== 3) throw malformed('global data');
  if (sp.tag !== T.OCTETS) throw malformed('security parameters');
  const inner = read(buf, sp.at);
  const [eid, boots, time, user, auth, priv] = children(buf, inner);
  if (!priv || eid.tag !== T.OCTETS || user.tag !== T.OCTETS || auth.tag !== T.OCTETS || priv.tag !== T.OCTETS || eid.value.length > 32) throw malformed('usm');
  const encrypted = data.tag === T.OCTETS;
  if (!encrypted && data.tag !== T.SEQUENCE) throw malformed('scoped pdu');
  return {
    msgId: readInt(mid), flags: fl.value[0], engine: { id: Buffer.from(eid.value), boots: readInt(boots), time: readInt(time) }, user: user.value.toString('utf8'),
    authParams: Buffer.from(auth.value), authAt: auth.at, privParams: Buffer.from(priv.value),
    data: encrypted ? Buffer.from(data.value) : buf.subarray(data.start, data.end), encrypted,
  };
}
export function verifyV3(buf: Buffer, p: V3Parsed, proto: AuthProtocol, key: Buffer): boolean {
  if (p.authParams.length !== AUTH_PARAMS_LEN[proto]) return false;
  const copy = Buffer.from(buf);
  copy.fill(0, p.authAt, p.authAt + p.authParams.length);
  return timingSafeEqual(hmac(proto, key, copy), p.authParams);
}
export function scopedPdu(plain: Buffer): PduResult {
  const top = read(plain, 0);
  if (top.tag !== T.SEQUENCE) throw malformed('scoped pdu');
  const [, , pdu] = children(plain, top);
  if (!pdu) throw malformed('scoped pdu');
  return parsePdu(plain, pdu);
}

/** usmStats report OIDs (RFC 3414 §5) and what each one means here. */
export const USM_REPORTS: Record<string, string> = {
  '1.3.6.1.6.3.15.1.1.1.0': 'unsupported_security_level',
  '1.3.6.1.6.3.15.1.1.2.0': 'not_in_time_window',
  '1.3.6.1.6.3.15.1.1.3.0': 'unknown_user',
  '1.3.6.1.6.3.15.1.1.4.0': 'unknown_engine_id',
  '1.3.6.1.6.3.15.1.1.5.0': 'wrong_digest',
  '1.3.6.1.6.3.15.1.1.6.0': 'decryption_error',
};

// ── The client ────────────────────────────────────────────────────────────────

export type SnmpConfig = { version: '2c'; community: string } | ({ version: '3' } & V3Security);
export interface SnmpAnswer { varbinds: { oid: string; value: SnmpValue }[]; errorStatus: number; errorIndex: number }

const MAX_DATAGRAM = 16_384;

/**
 * Send one request to `address`:`port` and wait for the first datagram that
 * comes back from exactly there and passes `accept`. Never more than one
 * socket, never longer than `deadline`.
 */
function exchange(address: string, port: number, payload: Buffer, deadline: number, accept: (b: Buffer) => boolean): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket(isIP(address) === 6 ? 'udp6' : 'udp4');
    let done = false;
    const finish = (err: Error | null, b?: Buffer) => {
      if (done) return; done = true; clearTimeout(t);
      try { sock.close(); } catch { /* already closed */ }
      if (err) reject(err); else resolve(b!);
    };
    const t = setTimeout(() => finish(new SnmpError('timeout', 'No SNMP answer within the timeout.')), Math.max(1, deadline - Date.now()));
    sock.on('error', (e) => finish(new SnmpError('socket', `SNMP socket error (${(e as NodeJS.ErrnoException).code ?? 'error'}).`)));
    sock.on('message', (msg, rinfo) => {
      if (rinfo.address.replace(/^::ffff:/, '') !== address.replace(/^::ffff:/, '') || rinfo.port !== port || msg.length > MAX_DATAGRAM) return;
      try { if (accept(msg)) finish(null, msg); } catch { /* not ours, or malformed: keep waiting */ }
    });
    sock.send(payload, port, address, (e) => { if (e) finish(new SnmpError('socket', `SNMP send failed (${(e as NodeJS.ErrnoException).code ?? 'error'}).`)); });
  });
}

const id31 = () => randomInt(1, 0x7fffffff);

/** GET `oids` (1–8) from an address that has already been judged. Throws SnmpError. */
export async function snmpGet(address: string, port: number, cfg: SnmpConfig, oids: readonly string[], timeoutMs: number): Promise<SnmpAnswer> {
  const deadline = Date.now() + timeoutMs;
  if (cfg.version === '2c') {
    const rid = id31();
    const b = await exchange(address, port, v2cGet(cfg.community, rid, oids), deadline, (m) => parseV2c(m).requestId === rid);
    const r = parseV2c(b);
    return { varbinds: r.varbinds, errorStatus: r.errorStatus, errorIndex: r.errorIndex };
  }
  // Discovery: the engine id, boots and time, from a Report.
  const dMsg = id31(), dReq = id31();
  const disc = parseV3(await exchange(address, port, v3Discovery(dMsg, dReq), deadline, (m) => parseV3(m).msgId === dMsg));
  if (!disc.engine.id.length) throw new SnmpError('malformed', 'The SNMP agent reported no engine id.');
  const keys = keysFor(cfg, disc.engine.id);
  let engine = { ...disc.engine };
  const sent = Date.now();
  for (let attempt = 0; attempt < 2; attempt++) {
    const msgId = id31(), rid = id31();
    const salt = randomBytes(8);
    const elapsed = Math.floor((Date.now() - sent) / 1000);
    const at = { ...engine, time: engine.time + elapsed };
    const b = await exchange(address, port, v3Get(cfg, keys, at, msgId, rid, oids, salt), deadline, (m) => parseV3(m).msgId === msgId);
    const p = parseV3(b);
    if (!p.engine.id.equals(disc.engine.id)) throw new SnmpError('malformed', 'The SNMP agent answered with another engine id.');
    if (!(p.flags & FLAG_AUTH)) {
      // An unauthenticated answer can only be a Report; it is believed only for what it says went wrong.
      const r = p.encrypted ? null : scopedPdu(p.data);
      const why = r?.type === T.REPORT ? USM_REPORTS[r.varbinds[0]?.oid ?? ''] : undefined;
      if (why === 'not_in_time_window' && attempt === 0) { engine = { ...p.engine }; continue; }
      throw new SnmpError(why === 'wrong_digest' || why === 'unknown_user' || why === 'decryption_error' || why === 'unsupported_security_level' ? 'auth' : 'malformed',
        why ? `The SNMP agent refused the request (${why}).` : 'The SNMP agent answered without authentication.');
    }
    if (!verifyV3(b, p, cfg.auth, keys.auth)) throw new SnmpError('auth', 'The SNMP answer failed authentication.');
    if (p.user !== cfg.user) throw new SnmpError('malformed', 'The SNMP answer names another user.');
    let plain: Buffer;
    if (keys.priv) {
      if (!p.encrypted || !(p.flags & FLAG_PRIV) || p.privParams.length !== 8) throw new SnmpError('auth', 'The SNMP answer was not encrypted.');
      plain = aesDecrypt(keys.priv, p.engine.boots, p.engine.time, p.privParams, p.data);
    } else {
      if (p.encrypted) throw new SnmpError('malformed', 'Encrypted SNMP answer to an unencrypted request.');
      plain = p.data;
    }
    const r = scopedPdu(plain);
    if (r.type === T.REPORT) {
      const why = USM_REPORTS[r.varbinds[0]?.oid ?? ''] ?? 'report';
      if (why === 'not_in_time_window' && attempt === 0) { engine = { ...p.engine }; continue; }
      throw new SnmpError('auth', `The SNMP agent refused the request (${why}).`);
    }
    if (r.requestId !== rid) throw new SnmpError('malformed', 'The SNMP answer is for another request.');
    return { varbinds: r.varbinds, errorStatus: r.errorStatus, errorIndex: r.errorIndex };
  }
  throw new SnmpError('auth', 'The SNMP agent refused the request (not_in_time_window).');
}
