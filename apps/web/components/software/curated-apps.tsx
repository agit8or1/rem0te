'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ShieldCheck } from 'lucide-react';
import { softwareApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { refusalText } from '@/components/software/software-ui';

/**
 * The curated application catalog (0.255, §257, sw.third-party-catalog): a
 * short reviewed list of named business applications, each with the
 * Authenticode publisher its installer must carry, how it is detected,
 * whether the vendor lets it go back to an older version, and its
 * validation state in words.
 *
 * Every entry is untested until it has run on a real device, and this says
 * so on every row in words, and nothing calls an untested entry more. Install
 * (on a device's Software tab only) goes through the existing one-click
 * path and the existing approval: nothing here approves, signs or runs
 * anything.
 */

export interface CuratedApp {
  id: string; name: string; publisher: string; category: string; wingetId: string;
  signers: string[]; signerEvidence: string;
  detection: { kind: 'display_name'; name: string; match: 'exact' | 'prefix'; version: string } | { kind: 'uninstall_key'; key: string; version: string };
  uninstall: { via: 'winget'; note: string };
  vendorRollback: { supported: true; method: string; note: string } | { supported: false; reason: string };
  source: { kind: string; manifests: string; vendor: string; verifiedAt: string; verifiedHow: string };
  validation: { state: 'untested' | 'validated'; words: string; at?: string };
}
export interface CuratedCatalogView { catalogVersion: string; reviewedAt: string; schema: number; entries: CuratedApp[] }

export function useCuratedCatalog() {
  return useQuery({
    queryKey: ['software-curated'],
    queryFn: () => softwareApi.curated().then((r) => r.data.data as CuratedCatalogView),
    retry: false,
    staleTime: 5 * 60_000,
  });
}

function detectionWords(d: CuratedApp['detection']): string {
  const v = d.version === 'apps_and_features' ? 'the version its manifest says it registers' : 'the package version';
  return d.kind === 'display_name'
    ? `A Programs and Features entry ${d.match === 'exact' ? 'named' : 'whose name starts with'} “${d.name}”, at least ${v}.`
    : `The uninstall key “${d.key}”, at least ${v}.`;
}

/** The state in words. Untested is the only state any entry has today. */
export function ValidationState({ v }: { v: CuratedApp['validation'] }) {
  return v.state === 'validated'
    ? <StatusBadge tone="success" label={`Validated on a device${v.at ? ` ${v.at}` : ''}`} data-curated-state="validated" />
    : <StatusBadge tone="warning" label="Untested" data-curated-state="untested" />;
}

export function CuratedApps({ canInstall, onInstall }: {
  /** Present only on a device's Software tab, when the server says an install is possible there. */
  canInstall?: boolean;
  onInstall?: (app: CuratedApp, version: string | null) => void;
}) {
  const { data, error, isLoading } = useCuratedCatalog();
  const [older, setOlder] = useState<{ id: string; version: string } | null>(null);

  return (
    <div className="space-y-2 rounded-md border p-2" data-testid="curated-apps">
      <div className="flex items-start gap-2">
        <ShieldCheck className="h-4 w-4 mt-0.5 shrink-0" aria-hidden />
        <div className="space-y-1">
          <p className="text-sm font-medium">Curated applications</p>
          <p className="text-xs text-muted-foreground">
            Well-known workplace applications from winget, each with the publisher whose Authenticode signature its installer must carry. The device checks that signature
            after the installer&apos;s hash and before anything runs, and refuses any other signer.{' '}
            {data && data.entries.every((a) => a.validation.state === 'untested')
              ? 'None of these has been run on a real device yet, so every one is shown as untested.'
              : 'An entry not yet run on a real device is shown as untested.'}
          </p>
        </div>
      </div>
      {isLoading ? <p className="text-xs text-muted-foreground">Loading…</p>
        : error ? <p className="text-xs text-muted-foreground" data-testid="curated-error">{refusalText(error, 'The curated catalog could not be loaded.')}</p>
        : data && (
          <>
            <ul className="divide-y text-xs" data-curated-list>
              {data.entries.map((a) => (
                <li key={a.id} className="py-2 space-y-1" data-curated-app={a.id}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="min-w-0">
                      <span className="font-medium">{a.name}</span> <span className="text-muted-foreground">· {a.publisher}</span>
                      <span className="block font-mono text-muted-foreground">{a.wingetId}</span>
                    </span>
                    <span className="flex items-center gap-2 shrink-0">
                      <ValidationState v={a.validation} />
                      {canInstall && onInstall && <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => onInstall(a, null)} data-curated-install={a.id}>Install</Button>}
                    </span>
                  </div>
                  <p data-curated-words>{a.validation.words}</p>
                  <p><span className="text-muted-foreground">Publisher checked on the device: </span>{a.signers.map((s) => `“${s}”`).join(' or ')}</p>
                  <p><span className="text-muted-foreground">Detected by: </span>{detectionWords(a.detection)}</p>
                  <p data-curated-rollback={a.vendorRollback.supported ? 'older-version' : 'none'}>
                    <span className="text-muted-foreground">Going back: </span>
                    {a.vendorRollback.supported
                      ? <>an older version can be installed after uninstalling this one (two requests, each approved). {a.vendorRollback.note}</>
                      : <>no vendor rollback. {a.vendorRollback.reason}</>}
                  </p>
                  {canInstall && onInstall && a.vendorRollback.supported && (
                    older?.id === a.id ? (
                      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); if (older.version.trim()) onInstall(a, older.version.trim()); }}>
                        <div className="space-y-1">
                          <Label htmlFor={`older-${a.id}`} className="text-xs">Older version (as winget-pkgs names it)</Label>
                          <Input id={`older-${a.id}`} className="h-7 w-40 text-xs" maxLength={64} value={older.version} onChange={(e) => setOlder({ id: a.id, version: e.target.value })} />
                        </div>
                        <Button type="submit" size="sm" variant="outline" className="h-7 text-xs" disabled={!/^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/.test(older.version.trim())}>Install this version</Button>
                        <Button type="button" size="sm" variant="ghost" className="h-7 text-xs" onClick={() => setOlder(null)}>Cancel</Button>
                      </form>
                    ) : <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={() => setOlder({ id: a.id, version: '' })}>Install an older version…</Button>
                  )}
                  <p className="text-muted-foreground">
                    Source: <a className="underline" href={a.source.manifests} target="_blank" rel="noopener noreferrer">winget-pkgs</a> (checked {a.source.verifiedAt}) · <a className="underline" href={a.source.vendor} target="_blank" rel="noopener noreferrer">vendor</a>
                  </p>
                </li>
              ))}
            </ul>
            <p className="text-xs text-muted-foreground">Catalog {data.catalogVersion}, reviewed {data.reviewedAt}. Uninstall from the managed software list once it is installed.</p>
          </>
        )}
    </div>
  );
}
