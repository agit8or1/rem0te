/**
 * 0.286 (§293, dm.network-facts): a computer's adapters as normalised facts,
 * from the inventory pass it already sends (EndpointInventory.networks:
 * name, mac, ipv4, gateway, dhcp, already sanitised on ingest).
 *
 * This is a reading of what the computer said about itself. rem0te does no
 * network discovery and no scanning: nothing here opens a socket, resolves a
 * name or asks another device anything (§293 checks the imports). Network
 * topology and discovery belong to ClientSt0r, OPNMGR or an approved
 * collector.
 *
 *   - MAC: six or eight hex pairs, upper case, colon separated; else null.
 *   - IPv4 and gateway: dotted quads with every octet ≤ 255; else null.
 *   - prefixLength and subnet: from 0.313 the Windows agent reports the
 *     address's prefix length (`prefixLength`, 1-32, from its contiguous
 *     subnet mask); a prefix in `a.b.c.d/n` form is read too, and wins. With
 *     neither (Linux and macOS agents, older Windows agents) both stay null,
 *     unknown. A subnet is never guessed from an address class.
 *   - networkKey, the stable endpoint↔network association: `subnet:<cidr>`
 *     when the subnet is known, else `gateway:<ip>` when the adapter names a
 *     default gateway, else null. Two computers of one customer with the same
 *     key are on the same network as far as their own reports go.
 *   - factKey, the row's identity on the computer: the MAC, else the
 *     adapter's name, so an address change updates the row instead of making
 *     a new one. A repeated key keeps the first adapter.
 *
 * Pure: no database, no clock, no network. Unit-tested by
 * scripts/unit-local-feeds.mjs.
 */

export interface NetworkFact {
  factKey: string;
  adapterName: string;
  mac: string | null;
  ipv4: string | null;
  prefixLength: number | null;
  subnet: string | null;
  gateway: string | null;
  dhcp: boolean | null;
  networkKey: string | null;
}

/** As many adapters as the inventory keeps (EndpointInventoryService.sanitizeNetworks). */
export const MAX_FACTS = 16;

const HEX_PAIR = /^[0-9A-F]{2}$/;

export function normaliseMac(v: unknown): string | null {
  if (typeof v !== 'string' || v.length > 32) return null;
  const m = v.trim().toUpperCase().replace(/-/g, ':');
  const pairs = m.split(':');
  if ((pairs.length !== 6 && pairs.length !== 8) || !pairs.every((p) => HEX_PAIR.test(p))) return null;
  return pairs.every((p) => p === '00') ? null : m;
}

/** A dotted quad, every octet 0–255 without leading zeros; the address alone (a prefix is read by splitAddress). */
export function normaliseIpv4(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const s = v.trim();
  const octets = s.split('.');
  if (octets.length !== 4 || !octets.every((o) => /^\d{1,3}$/.test(o))) return null;
  const parts = octets.map(Number);
  if (parts.some((n) => n > 255)) return null;
  return parts.join('.');
}

function splitAddress(v: unknown): { ip: string | null; prefix: number | null } {
  if (typeof v !== 'string') return { ip: null, prefix: null };
  const [addr, pre, extra] = v.trim().split('/');
  if (extra !== undefined) return { ip: null, prefix: null };
  const ip = normaliseIpv4(addr);
  if (!ip) return { ip: null, prefix: null };
  if (pre === undefined) return { ip, prefix: null };
  if (!/^\d{1,2}$/.test(pre) || Number(pre) > 32) return { ip, prefix: null };
  return { ip, prefix: Number(pre) };
}

/** The network address of `ip/prefix` as a CIDR. */
export function subnetOf(ip: string, prefix: number): string {
  const n = ip.split('.').reduce((a, o) => (a * 256) + Number(o), 0);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const net = (n & mask) >>> 0;
  return `${[24, 16, 8, 0].map((s) => (net >>> s) & 255).join('.')}/${prefix}`;
}

export function networkFactsOf(networks: unknown): NetworkFact[] {
  if (!Array.isArray(networks)) return [];
  const out: NetworkFact[] = [];
  const seen = new Set<string>();
  for (const raw of networks.slice(0, MAX_FACTS)) {
    const o = (raw ?? {}) as Record<string, unknown>;
    const adapterName = typeof o.name === 'string' ? o.name.trim().slice(0, 128) : '';
    if (!adapterName) continue;
    const mac = normaliseMac(o.mac);
    const split = splitAddress(o.ipv4);
    const ip = split.ip;
    const reported = typeof o.prefixLength === 'number' && Number.isInteger(o.prefixLength) && o.prefixLength >= 1 && o.prefixLength <= 32 ? o.prefixLength : null;
    const prefix = split.prefix ?? (ip ? reported : null);
    const gateway = normaliseIpv4(o.gateway);
    const subnet = ip && prefix !== null ? subnetOf(ip, prefix) : null;
    const factKey = mac ? `mac:${mac}` : `name:${adapterName.toLowerCase()}`;
    if (seen.has(factKey)) continue;
    seen.add(factKey);
    out.push({
      factKey, adapterName, mac, ipv4: ip, prefixLength: subnet ? prefix : null, subnet, gateway,
      dhcp: typeof o.dhcp === 'boolean' ? o.dhcp : null,
      networkKey: subnet ? `subnet:${subnet}` : gateway && gateway !== '0.0.0.0' ? `gateway:${gateway}` : null,
    });
  }
  return out;
}
