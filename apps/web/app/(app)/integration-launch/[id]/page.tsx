'use client';

import { useEffect, useRef, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import Link from 'next/link';
import { integrationLaunchApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';

/**
 * Where a ClientSt0r remote launch link lands (0.158, contract revision 3,
 * P6). The link names a request and nothing else: no credential, no RustDesk
 * ID, no password. It is good only for the person it was issued for, signed
 * in here, until it expires. This page marks it opened and shows that
 * computer's own page, where Connect is the ordinary Connect: this person's
 * access, the launch policy and any confirmation decide, as always.
 */
export default function IntegrationLaunchPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const [problem, setProblem] = useState<{ title: string; text: string } | null>(null);
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    integrationLaunchApi.open(id).then((r) => {
      const v = r.data?.data as { endpointId: string } | undefined;
      if (!v?.endpointId) throw new Error('no device');
      router.replace(`/endpoints/${encodeURIComponent(v.endpointId)}?launch=${encodeURIComponent(id)}`);
    }).catch((e: { response?: { status?: number; data?: { message?: string } } }) => {
      const status = e.response?.status;
      if (status === 410) setProblem({ title: 'This link has expired', text: 'Launch links last ten minutes. Ask for a new one from the ticket.' });
      else setProblem({ title: 'This link cannot be opened', text: e.response?.data?.message ?? 'It does not exist, or it was issued for someone else. A launch link works only for the technician it was made for, signed in to Rem0te.' });
    });
  }, [id, router]);

  return (
    <div className="p-4 sm:p-6 max-w-xl">
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Remote launch from ClientSt0r</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          {problem ? (
            <>
              <StatusBadge tone="warning" label={problem.title} />
              <p>{problem.text}</p>
              <p><Link className="underline" href="/endpoints">Go to Devices</Link></p>
            </>
          ) : (
            <p role="status">Opening the device&apos;s page…</p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
