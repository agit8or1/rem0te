'use client';

import { findingKinds, type KindInput } from '@/lib/finding-kinds';
import { shortDate } from '@/lib/security-exceptions';

/**
 * 0.170 (§160): what kind of result a finding is, in words with its times
 * (lib/finding-kinds.ts): stale, unknown, never checked, excepted, managed by
 * another authority, a partial count, and the antivirus product it reads.
 * Display only; makes no request.
 */
export function FindingKindLines({ f, ago }: { f: KindInput; ago: (iso: string) => string }) {
  const lines = findingKinds(f, (iso) => `${shortDate(iso)} (${ago(iso)})`).filter((l) => l.kind !== 'provider');
  if (!lines.length) return null;
  return (
    <ul className="space-y-0.5 text-xs text-muted-foreground" data-testid="finding-kinds">
      {lines.map((l) => (
        <li key={l.kind} data-kind={l.kind}><span className="font-medium text-foreground">{l.label}:</span> {l.text}</li>
      ))}
    </ul>
  );
}
