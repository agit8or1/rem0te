'use client';

/**
 * 0.165 (ux.queue-links): says, in words, that a page opened from a filtered
 * link shows one customer, and offers to show every customer the person can
 * see. The filter itself is applied by the page's API under its own
 * permissions (lib/scope-param.ts).
 */
export function ScopeFilterNote({ onClear }: { onClear: () => void }) {
  return (
    <p className="text-xs text-muted-foreground" data-testid="scope-filter-note">
      Showing one customer, from a filtered link.{' '}
      <button type="button" onClick={onClear} className="underline underline-offset-2 hover:text-foreground">Show every customer you can see</button>
    </p>
  );
}
