'use client';

/**
 * What a Legacy Connect's evidence shows beyond its stage (0.171, §161): the
 * failure reason, transport reports from the technician's Connect script,
 * what hbbs said at launch, consent, and what Rem0te cannot see. The words
 * come from the API (sessions/connect-timeline.ts); this only draws them.
 * Display only: it makes no request.
 */
export interface ConnectTimelineView {
  status: string;
  current: string;
  failure: null | { reason: string | null; text: string; by: string | null };
  transport: { reason: string; text: string; at: string }[];
  atLaunch: null | { state: string; text: string };
  consent: { enforced: boolean; text: string };
  cannotSee: readonly string[];
}

export function ConnectTimelineNotes({ t }: { t: ConnectTimelineView }) {
  return (
    <div className="space-y-2 text-xs" data-testid="connect-timeline" data-current={t.current}>
      <p><span className="font-medium">Stage:</span> {t.status}</p>
      {t.failure && (
        <p className="text-status-critical" data-testid="connect-failure" data-reason={t.failure.reason ?? ''}>
          <span className="font-medium">Why it failed:</span> {t.failure.text}{t.failure.by ? ` (said by ${t.failure.by})` : ''}
        </p>
      )}
      {t.transport.map((x) => (
        <p key={x.reason} className="text-status-warning" data-testid="connect-transport" data-reason={x.reason}>
          <span className="font-medium">Transport:</span> {x.text}
        </p>
      ))}
      {t.atLaunch && <p className="text-muted-foreground" data-testid="connect-at-launch" data-state={t.atLaunch.state}>{t.atLaunch.text}</p>}
      <p className="text-muted-foreground"><span className="font-medium text-foreground">Consent:</span> {t.consent.text}</p>
      <details>
        <summary className="cursor-pointer font-medium">What Rem0te cannot see</summary>
        <ul className="mt-1 list-disc space-y-0.5 pl-4 text-muted-foreground" data-testid="connect-cannot-see">
          {t.cannotSee.map((c) => <li key={c}>{c}</li>)}
        </ul>
      </details>
    </div>
  );
}
