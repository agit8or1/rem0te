'use client';

/**
 * The tabs of a hub (0.31; 0.87), drawn above the page from the same model as
 * the sidebar: every visible entry sharing the page's hub, advanced entries
 * included, so Standard mode never makes a page unreachable. Only on a hub
 * entry's own page: a device's workspace (/endpoints/abc) has its own tabs.
 *
 * 0.112: one row, never a sideways scroll bar. A hub with more pages than fit
 * (Administration has sixteen) shows the tabs that fit, the current page
 * always among them, and puts the rest under *More*. Widths are measured from
 * an inert copy of the row, so the choice follows the real labels and font.
 */
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useLayoutEffect, useRef, useState } from 'react';
import { ChevronDown } from 'lucide-react';
import { cn } from '@/lib/utils';
import { useNavCtx, useNavigation } from '@/lib/navigation';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import { fitTabs, hubTabs, type NavLeaf } from './nav-model';

const tabClass = 'flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-t border-b-2 px-3 py-2 text-sm font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring';

export function SectionTabs() {
  const pathname = usePathname() ?? '/';
  const ctx = useNavCtx();
  const { prefs } = useNavigation();
  const tabs = hubTabs(pathname, ctx);
  const rowRef = useRef<HTMLDivElement>(null);
  const measureRef = useRef<HTMLDivElement>(null);
  const moreRef = useRef<HTMLSpanElement>(null);
  const [fitFor, setFit] = useState<{ key: string; shown: number[]; hidden: number[] } | null>(null);
  const key = tabs ? `${tabs.hub}|${tabs.current.href}|${tabs.items.map((i) => i.href).join(',')}|${prefs.mode}` : '';

  useLayoutEffect(() => {
    if (!tabs) return;
    const row = rowRef.current, measure = measureRef.current;
    if (!row || !measure) return;
    const run = () => {
      // The copy's last child is the More button, measured apart.
      const widths = [...measure.children].slice(0, tabs.items.length).map((c) => (c as HTMLElement).getBoundingClientRect().width + 2);
      const moreWidth = (moreRef.current?.getBoundingClientRect().width ?? 80) + 8;
      const current = tabs.items.findIndex((i) => i.href === tabs.current.href);
      setFit({ key, ...fitTabs(widths, row.clientWidth, moreWidth, current) });
    };
    run();
    const ro = new ResizeObserver(run);
    ro.observe(row);
    return () => ro.disconnect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  if (!tabs) return null;
  // A fit belongs to the tabs it was measured for; another page's is never used (it may name tabs this one has not).
  const fit = fitFor?.key === key ? fitFor : null;
  const quiet = (tier: NavLeaf['tier'], active: boolean) => prefs.mode === 'standard' && tier === 'advanced' && !active;
  const shown = fit ? fit.shown.filter((i) => i < tabs.items.length).sort((a, b) => a - b) : tabs.items.map((_, i) => i);
  const hidden = (fit?.hidden ?? []).filter((i) => i < tabs.items.length);

  return (
    <nav aria-label={`${tabs.label} pages`} className="relative overflow-hidden border-b bg-background px-4 md:px-6" data-section-tabs={tabs.hub}>
      {/* The inert copy the widths are measured from: never seen, never focused, never read. */}
      <div ref={measureRef} aria-hidden="true" className="pointer-events-none invisible absolute left-0 top-0 flex h-0 w-max overflow-hidden" data-tabs-measure>
        {tabs.items.map(({ href, label, icon: Icon }) => (
          <span key={href} className={cn(tabClass, 'border-transparent')}><Icon className="h-4 w-4" />{label}</span>
        ))}
        <span ref={moreRef} className={cn(tabClass, 'border-transparent')}>More<ChevronDown className="h-3.5 w-3.5" /></span>
      </div>
      <div ref={rowRef} className="-mb-px flex min-w-0 gap-0.5 overflow-hidden">
        {shown.map((idx) => {
          const { href, label, icon: Icon, tier } = tabs.items[idx];
          const active = href === tabs.current.href;
          return (
            <Link key={href} href={href} aria-current={active ? 'page' : undefined} data-tier={tier}
              className={cn(
                tabClass,
                active ? 'border-primary text-foreground' : 'border-transparent text-muted-foreground hover:text-foreground',
                // In Standard, the pages the menu leaves out are still here; quieter, never hidden.
                quiet(tier, active) && 'font-normal',
              )}>
              <Icon className="h-4 w-4" aria-hidden="true" />
              {label}
            </Link>
          );
        })}
        {hidden.length > 0 && (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button type="button" className={cn(tabClass, 'border-transparent text-muted-foreground hover:text-foreground data-[state=open]:text-foreground')}
                aria-label={`More ${tabs.label} pages (${hidden.length})`} data-testid="section-tabs-more">
                More<ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="max-h-[70vh] w-60 overflow-y-auto" data-testid="section-tabs-more-menu">
              {hidden.map((idx) => {
                const { href, label, icon: Icon, tier } = tabs.items[idx];
                return (
                  <DropdownMenuItem key={href} asChild>
                    <Link href={href} data-tier={tier} className={cn('gap-2', quiet(tier, false) && 'font-normal')}>
                      <Icon className="h-4 w-4" aria-hidden="true" />{label}
                    </Link>
                  </DropdownMenuItem>
                );
              })}
            </DropdownMenuContent>
          </DropdownMenu>
        )}
      </div>
    </nav>
  );
}
