'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { useMutation } from '@tanstack/react-query';
import { usePermissions } from '@/lib/auth';
import { useLocationSearch } from '@/lib/client-hooks';
import { PageHeader } from '@/components/common/page-header';
import { apiError } from '@/components/security-controls/shared';
import { connectApi } from '@/lib/connect';

/**
 * Quick Connect, this server as the initiator (0.271, §274; QUICK_CONNECT_UI.md
 * A5). The other application's administrator approved in their own console
 * and their server sent this browser back with a signed acceptance and a
 * single-use code. The server checks the state belongs to this session, then
 * does the exchange itself; this page only hands it the address's query.
 */
export default function CallbackPage() {
  const { isPlatformAdmin } = usePermissions();
  const search = useLocationSearch();
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const m = useMutation({
    mutationFn: () => connectApi.callback(search).then((r) => r.data.data),
    onSuccess: (c) => setDone(c.id),
    onError: (e) => setError(apiError(e).message),
  });
  const { mutate, isIdle } = m;
  useEffect(() => { if (isPlatformAdmin && search && isIdle) mutate(); }, [isPlatformAdmin, search, isIdle, mutate]);
  if (!isPlatformAdmin) return <div className="p-6 text-sm text-muted-foreground">Only a Platform Admin can complete a Quick Connect.</div>;
  return (
    <div className="max-w-3xl space-y-4 p-6">
      <PageHeader title="Quick Connect" />
      {m.isPending && <p className="text-sm text-muted-foreground" role="status">Completing the exchange with the other application…</p>}
      {error && <p className="text-sm text-status-critical" role="alert" data-testid="connect-callback-error">{error}</p>}
      {done && <p className="text-sm" data-testid="connect-callback-done">Exchanged. <Link href={`/settings/integrations/connected-applications/${done}`} className="underline">Compare the verification code and approve</Link>.</p>}
      {!search && <p className="text-sm text-muted-foreground">There is no answer in this address.</p>}
    </div>
  );
}
