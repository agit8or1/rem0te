/**
 * 0.183 (§173, outbound L-3): read a fetch Response's body as text, never
 * holding more than `maxBytes` in memory. `res.text()` reads the whole body
 * first, so a hostile or compromised server (an identity provider's JWKS, or
 * whatever answers at a typed public address) could stream an unbounded body
 * into the API.
 *
 *   mode 'refuse'    more than maxBytes throws (BodyTooLarge), the stream is
 *                    cancelled;
 *   mode 'truncate'  the first maxBytes are returned and the rest cancelled.
 */
export class BodyTooLarge extends Error {
  constructor() { super('response body too large'); this.name = 'BodyTooLarge'; }
}

export async function readCapped(res: Response, maxBytes: number, mode: 'refuse' | 'truncate' = 'refuse'): Promise<string> {
  const declared = Number(res.headers.get('content-length') ?? '');
  if (mode === 'refuse' && Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw new BodyTooLarge();
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (total + value.length > maxBytes) {
      await reader.cancel().catch(() => undefined);
      if (mode === 'refuse') throw new BodyTooLarge();
      chunks.push(value.subarray(0, maxBytes - total));
      break;
    }
    chunks.push(value);
    total += value.length;
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength))).toString('utf8');
}
