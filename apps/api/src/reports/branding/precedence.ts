/**
 * Which branding a security report prints (0.135, sec.reports-customer-branding,
 * §127; docs/security-reports.md). Pure: no import, no clock.
 *
 *   1. the customer's own branding, on a report about that customer (a
 *      customer or one of its sites), when it has a name or a logo;
 *   2. otherwise the MSP's (0.131), when it has a name or a logo;
 *   3. otherwise none.
 *
 * Branding is taken whole, never mixed: a customer with a logo and no name
 * prints its logo and no name, never the MSP's name beside the customer's
 * logo. On a customer-branded report the MSP's name, when it has one, stays
 * in the footer as "Prepared by <MSP>"; the MSP's logo does not appear. A
 * report about every customer is the MSP's: it carries no customer's
 * branding.
 */

export interface BrandingSide<L> {
  name: string | null;
  logo: L | null;
}

export type BrandingSource = 'customer' | 'msp' | 'none';

export interface ChosenBranding<L> {
  source: BrandingSource;
  name: string | null;
  logo: L | null;
  /** The MSP's name for the footer of a customer-branded report; null otherwise. */
  preparedBy: string | null;
}

const has = <L>(b: BrandingSide<L> | null): b is BrandingSide<L> => !!b && (!!b.name || !!b.logo);

export function chooseBranding<L>(customer: BrandingSide<L> | null, msp: BrandingSide<L> | null): ChosenBranding<L> {
  if (has(customer)) return { source: 'customer', name: customer.name, logo: customer.logo, preparedBy: msp?.name ?? null };
  if (has(msp)) return { source: 'msp', name: msp.name, logo: msp.logo, preparedBy: null };
  return { source: 'none', name: null, logo: null, preparedBy: null };
}
