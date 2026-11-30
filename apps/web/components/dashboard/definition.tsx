'use client';

import Link from 'next/link';
import { Info } from 'lucide-react';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import type { DefinitionEntry } from '@/lib/dashboard-panels';

/**
 * What a dashboard figure or panel counts (0.101, UX P0-6, acceptance U-6):
 * a small button beside the title that opens the definition and, when a page
 * lists them, a link to the records behind it. Makes no request.
 */
export function Definition({ d, testId, hideLink }: { d: DefinitionEntry; testId: string; hideLink?: boolean }) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button type="button" aria-label={`What ${d.title} counts`} data-testid={testId}
          className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
          <Info className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-72" data-testid={`${testId}-content`}>
        <DropdownMenuLabel className="font-normal">
          <span className="block text-sm font-semibold">{d.title}</span>
          <span className="mt-1 block text-xs leading-snug text-muted-foreground">{d.counts}</span>
        </DropdownMenuLabel>
        {d.href && !hideLink && (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuItem asChild><Link href={d.href}>{d.hrefLabel ?? 'Show the records'}</Link></DropdownMenuItem>
          </>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
