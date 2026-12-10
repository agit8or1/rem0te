'use client';

import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { policyReviewsApi, type PolicyReviewKind } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { useToast } from '@/hooks/use-toast';
import { useAsks } from '@/lib/confirm-policy';
import { formatDate } from '@/lib/utils';
import { REVIEW_KIND_WORDS, REVIEW_STATE_WORDS, type ReviewState } from '@/lib/policy-expiry';

interface ReviewRow {
  kind: PolicyReviewKind; id: string; name: string; customerName: string | null; status: string; href: string;
  neverExpireAt: string | null; legacy: boolean; reviewDueAt: string | null; reviewedAt: string | null; state: ReviewState; mayReview: boolean;
}

const TONE: Record<ReviewState, Tone> = { needs_review: 'warning', review_due_soon: 'pending', reviewed: 'success', not_applicable: 'neutral' };

/**
 * Policies needing review (0.188, §178): every signed policy that never
 * expires, as an exception, with its review date. "Mark reviewed" records a
 * review (audited; asks to confirm it is you); replacing one is a new policy
 * or revision from its own page. Drawn only when there is one: a reader the
 * API refuses (not a Platform Admin or the customer's Business Owner), and an
 * install with none, see nothing.
 */
export function PolicyReviewsCard({ businessId }: { businessId?: string | null }) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const asks = useAsks('policy.neverexpire');
  const { data } = useQuery({
    queryKey: ['policy-reviews', businessId ?? ''],
    queryFn: () => policyReviewsApi.list(businessId || null).then((r) => r.data.data as ReviewRow[]),
    retry: false,
  });
  const mark = useMutation({
    mutationFn: (r: ReviewRow) => policyReviewsApi.reviewed(r.kind, r.id),
    onSuccess: () => { toast({ title: 'Review recorded', description: 'The next review is due in 90 days.' }); void qc.invalidateQueries({ queryKey: ['policy-reviews'] }); },
    onError: (e) => toast({ title: 'Not recorded', description: (e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? 'The review was refused.', variant: 'destructive' }),
  });
  if (!data || data.length === 0) return null;
  return (
    <Card data-testid="policy-reviews">
      <CardHeader className="pb-3"><CardTitle className="text-sm">Policies that never expire</CardTitle></CardHeader>
      <CardContent className="space-y-2 text-xs">
        <p className="text-muted-foreground">
          A signed policy expires after 90 days unless someone made it never expire, as an exception. Each exception is reviewed every 90 days: record that it still stands, or replace it with one that expires from its own page. A review never stops a policy.
        </p>
        <ul className="divide-y">
          {data.map((r) => (
            <li key={`${r.kind}:${r.id}`} className="flex flex-wrap items-center gap-2 py-2" data-testid={`policy-review-${r.id}`}>
              <StatusBadge tone={TONE[r.state]} label={REVIEW_STATE_WORDS[r.state]} />
              <Link className="font-medium underline" href={r.href}>{r.name}</Link>
              <span className="text-muted-foreground">
                {REVIEW_KIND_WORDS[r.kind] ?? r.kind}{r.customerName ? ` · ${r.customerName}` : ''}
                {r.reviewDueAt ? ` · review due ${formatDate(r.reviewDueAt)}` : ''}
                {r.legacy ? ' · kept from before 0.188' : r.neverExpireAt ? ` · exception since ${formatDate(r.neverExpireAt)}` : ''}
                {r.reviewedAt ? ` · last reviewed ${formatDate(r.reviewedAt)}` : ''}
              </span>
              {r.mayReview && (
                <Button size="sm" variant="outline" className="ml-auto" disabled={mark.isPending} onClick={() => mark.mutate(r)} data-testid={`policy-review-mark-${r.id}`}>
                  {asks ? 'Mark reviewed (confirm it is you)' : 'Mark reviewed'}
                </Button>
              )}
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}
