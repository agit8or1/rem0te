'use client';

/**
 * 0.165 (ux.queue-links): says, in words, that a page opened from a filtered
 * link shows one customer, and offers to show every customer the person can
 * see. The filter itself is applied by the page's API under its own
 * permissions (lib/scope-param.ts).
 */
export function ScopeFilterNote({ onClear, what = 'one customer' }: { onClear: () => void; /** 0.167: "one site", "your favourite devices". */ what?: string }) {
  return (
    <p className="text-xs text-muted-foreground" data-testid="scope-filter-note">
      Showing {what}, from a filtered link.{' '}
      <button type="button" onClick={onClear} className="underline underline-offset-2 hover:text-foreground">{what === 'one customer' ? 'Show every customer you can see' : 'Show everything you can see'}</button>
    </p>
  );
}
