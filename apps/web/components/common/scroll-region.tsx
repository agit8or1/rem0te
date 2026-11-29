import { forwardRef, type HTMLAttributes } from 'react';
import { cn } from '@/lib/utils';

/**
 * A box that scrolls its own content (a wide table, a long command), reachable
 * from the keyboard so its hidden part can be scrolled without a mouse
 * (axe `scrollable-region-focusable`, WCAG 2.1.1). It is a named region, so a
 * screen reader announces what it holds when it takes focus. 0.98, UX P0-8.
 */
export const ScrollRegion = forwardRef<HTMLDivElement, HTMLAttributes<HTMLDivElement> & { label: string }>(
  function ScrollRegion({ label, className, ...rest }, ref) {
    return (
      <div
        ref={ref}
        role="region"
        aria-label={label}
        tabIndex={0}
        className={cn('focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2', className)}
        {...rest}
      />
    );
  },
);
