'use client';

import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { ago } from './device-model';

/**
 * Antivirus registered with Windows Security Center (0.254,
 * sec.edr-integrations, §256; docs/security-center.md), on the device's
 * Security tab.
 *
 * **Reported only, and not EDR.** These are the products Windows Security
 * Center lists, each in its own words through Security Center, decoded by an
 * unofficial reading of productState that Microsoft does not document. Rem0te
 * reads them and changes nothing; it does not talk to any vendor's console or
 * API, and this is not a replacement for an EDR, MDR or dedicated security
 * platform. Display only: the words come from the server's view
 * (security-findings.service.ts antivirusProductsView). Windows Server has no
 * Security Center, which the card says; it never says "none installed" there.
 */

type Scanner = 'on' | 'off' | 'unrecognised' | 'not_reported';
type Signatures = 'up_to_date' | 'out_of_date' | 'unrecognised' | 'not_reported';
interface Product { name: string; scanner: Scanner; signatures: Signatures; owner: string; productState: string | null }
export interface AntivirusProductsView {
  reason: 'not_collected' | 'unsupported' | 'not_checked' | null;
  platform: string | null;
  checkedAt: string | null;
  stale: boolean;
  defender: { supported: boolean; realTimeProtection: boolean | null; runningMode: string | null } | null;
  protectedBy: string[];
  securityCenter: {
    state: 'read' | 'not_available' | 'unreadable' | 'not_reported';
    error: string | null;
    antivirus: Product[];
    antispyware: Product[];
    firewall: Product[];
  } | null;
}

const SCANNER: Record<Scanner, { tone: Tone; label: string }> = {
  on: { tone: 'success', label: 'Reports on' }, off: { tone: 'critical', label: 'Reports off' },
  unrecognised: { tone: 'unknown', label: 'State not recognised' }, not_reported: { tone: 'unknown', label: 'No state reported' },
};
const SIGS: Record<Signatures, { tone: Tone; label: string }> = {
  up_to_date: { tone: 'success', label: 'Up to date' }, out_of_date: { tone: 'critical', label: 'Out of date' },
  unrecognised: { tone: 'unknown', label: 'Not recognised' }, not_reported: { tone: 'unknown', label: 'Not reported' },
};
const REASON: Record<Exclude<AntivirusProductsView['reason'], null>, string> = {
  not_collected: 'Not collected on this platform. Windows Security Center exists on Windows only; nothing is reported for macOS or Linux, and nothing is assumed.',
  unsupported: 'Not collected on this platform.',
  not_checked: 'Not checked yet. Run the Microsoft Defender check (or all security checks) from the Diagnostics tab.',
};
const SC_STATE: Record<Exclude<NonNullable<AntivirusProductsView['securityCenter']>['state'], 'read'>, string> = {
  not_available: 'Not available on this edition of Windows: Windows Server has no Security Center, so another antivirus cannot be read here. This does not mean none is installed.',
  unreadable: 'Windows Security Center could not be read',
  not_reported: 'Not reported: this device’s agent is older than 0.254, which reads Security Center whether or not Defender answers. Update the agent to see every registered product.',
};

function ProductTable({ caption, kind, rows, signatures }: { caption: string; kind: string; rows: Product[]; signatures: boolean }) {
  if (!rows.length) return null;
  return (
    <table className="w-full text-left text-xs" data-testid={`av-products-${kind}`}>
      <caption className="mb-1 text-left text-sm font-semibold">{caption}</caption>
      <thead>
        <tr className="border-b">
          <th scope="col" className="py-1 pr-2 font-medium">Product</th>
          <th scope="col" className="py-1 pr-2 font-medium">State</th>
          {signatures && <th scope="col" className="py-1 pr-2 font-medium">Signatures</th>}
          <th scope="col" className="py-1 pr-2 font-medium">Reported value</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((p) => (
          <tr key={`${p.name}-${p.productState ?? 'none'}`} className="border-b last:border-0" data-product={p.name} data-scanner={p.scanner} data-signatures={p.signatures}>
            <th scope="row" className="py-1 pr-2 font-normal">{p.name}</th>
            <td className="py-1 pr-2"><StatusBadge {...SCANNER[p.scanner]} /></td>
            {signatures && <td className="py-1 pr-2"><StatusBadge {...SIGS[p.signatures]} /></td>}
            <td className="py-1 pr-2 font-mono">{p.productState ?? 'None'}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function AntivirusProductsCard({ view }: { view: AntivirusProductsView | undefined }) {
  if (!view) return null;
  const sc = view.securityCenter;
  const empty = sc?.state === 'read' && !sc.antivirus.length && !sc.antispyware.length && !sc.firewall.length;
  return (
    <Card data-testid="antivirus-products" data-reason={view.reason ?? ''} data-sc-state={sc?.state ?? ''}>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">Antivirus registered with Windows</CardTitle>
        <p className="text-xs text-muted-foreground">
          The antivirus, antispyware and firewall products Windows Security Center lists, each as it reports itself. Reported only: Rem0te reads this list, changes nothing and does not connect to any vendor’s console. It is not an EDR and does not replace one.
        </p>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {view.reason && <p className="text-muted-foreground" data-testid="antivirus-products-reason">{REASON[view.reason]}</p>}
        {!view.reason && (
          <>
            <p className="text-xs text-muted-foreground">
              Read {view.checkedAt ? ago(view.checkedAt) : 'at an unknown time'}{view.stale ? '; this reading is older than four days and may no longer be true' : ''}.
            </p>
            {view.protectedBy.length > 0 && (
              <p data-testid="antivirus-protected-by" className="flex flex-wrap items-center gap-2">
                <StatusBadge tone="info" label="Judged on another antivirus" />
                <span>Defender’s real-time protection is not on here, so the antivirus findings are judged on {view.protectedBy.join(', ')}, which reports itself on.</span>
              </p>
            )}
            {sc && sc.state !== 'read' && (
              <p className="text-muted-foreground" data-testid="antivirus-products-state">
                {sc.state === 'unreadable' ? `${SC_STATE.unreadable}${sc.error ? `: ${sc.error}` : ''}.` : SC_STATE[sc.state]}
              </p>
            )}
            {empty && <p className="text-muted-foreground" data-testid="antivirus-products-none">Security Center lists no products on this device.</p>}
            {sc?.state === 'read' && (
              <>
                <ProductTable caption="Antivirus" kind="antivirus" rows={sc.antivirus} signatures />
                <ProductTable caption="Antispyware" kind="antispyware" rows={sc.antispyware} signatures />
                <ProductTable caption="Firewall" kind="firewall" rows={sc.firewall} signatures={false} />
              </>
            )}
            <p className="text-xs text-muted-foreground">
              Microsoft does not document how Security Center encodes a product’s state; Rem0te’s reading of it is unofficial, so a state it does not recognise is shown as such and never counted as on. A product removed without cleaning up can stay listed, and an administrator can register one that is not there. Third-party firewalls are listed, not yet judged.
            </p>
          </>
        )}
      </CardContent>
    </Card>
  );
}
