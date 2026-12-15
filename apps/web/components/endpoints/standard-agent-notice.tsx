'use client';

import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { AlertTriangle } from 'lucide-react';
import { updateTrustApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';

type StandardAgents = { count: number; mode: 'legacy_allowed' | 'signed_only'; modeSource?: 'chosen' | 'unsigned'; legacyPortalMigration: boolean; legacyRetired: boolean };

/**
 * 0.202 (§194, sec.standard-agent-portal-trust): the fleet notice. A
 * Platform Admin sees how many standard (legacy) agents are left, each
 * read-only until it is moved to the signed agent. Drawn only when there is
 * at least one: nothing that cannot apply is drawn (STANDALONE_REQUIREMENTS).
 */
export function StandardAgentNotice({ compact = false }: { compact?: boolean } = {}) {
  const { isPlatformAdmin } = usePermissions();
  const { data } = useQuery<StandardAgents>({
    queryKey: ['standard-agents'],
    queryFn: () => updateTrustApi.standardAgents().then((r) => r.data.data),
    enabled: !!isPlatformAdmin,
    refetchInterval: 300_000,
    retry: false,
  });
  if (!isPlatformAdmin || !data || data.count < 1) return null;
  const n = data.count;
  // 0.208 (§202): the dashboard's one-line form, in its header, so the fitted layout keeps its rows.
  if (compact) {
    return (
      <Link href="/endpoints?agent=standard" data-testid="standard-agent-notice-compact"
        className="inline-flex items-center gap-1 text-status-warning underline"
        title="The standard (legacy) agent cannot verify what the portal sends, so these devices are read-only until migrated to the signed agent.">
        <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
        {n} standard {n === 1 ? 'agent' : 'agents'}, read-only until migrated
      </Link>
    );
  }
  return (
    <div role="note" data-testid="standard-agent-notice" className="flex flex-wrap items-start gap-x-2 gap-y-1 rounded-md border border-status-warning-base/40 bg-status-warning-soft p-3 text-sm">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-status-warning" aria-hidden="true" />
      <span>
        <strong>{n} {n === 1 ? 'device runs' : 'devices run'} the standard agent</strong>, read-only until migrated: {n === 1 ? 'it reports' : 'they report'}, but
        the portal hands {n === 1 ? 'it' : 'them'} no update, reinstall, password rotation or anything else that runs code. Upgrade each to the full (signed) agent.
      </span>
      <span className="ml-auto flex gap-3">
        <Link className="underline" href="/endpoints?agent=standard">Show them</Link>
        <Link className="underline" href="/endpoints/full-agent">Full agent</Link>
      </span>
    </div>
  );
}
