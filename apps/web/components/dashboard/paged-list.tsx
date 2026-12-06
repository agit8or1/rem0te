'use client';

import { useLayoutEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { focusAfterPage, pageOf, rowsThatFit, type PagingControl } from '@/lib/dashboard-layout';

/** The paging footer's height: one line of text and two 24 px buttons. */
export const FOOTER_H = 30;

/**
 * A dashboard list that shows only whole rows (0.129). In the fitted layout
 * it measures the box its card gives it and shows as many complete rows as
 * fit (lib/dashboard-layout.ts rowsThatFit), with "Showing 1–5 of 18", a
 * previous and next page, and "View all" to the filtered page when there are
 * more. Out of the fitted layout (a phone, high zoom, a short window) it
 * shows `flowRows` at a time and the page scrolls.
 *
 * It never scrolls inside itself: every row is `rowHeight` tall and only
 * the rows that fit are drawn. Its page is its own state, so a refresh of the
 * data keeps the page (clamped if the list got shorter) and the focus.
 *
 * 0.132: when a page change (a click, or a refresh that shortened the list)
 * disables the paging control that has focus, focus moves to the other
 * control, or to the list's region (tabIndex -1) when neither is left
 * (focusAfterPage). 0.129 left it on the disabled button and the browser
 * dropped it to the page body.
 */
export function PagedList<T>({
  id, label, items, rowHeight, fit, flowRows, renderRow, rowKey, header, headerHeight = 0, viewAll, empty,
}: {
  /** Stable id: the test hooks and the footer's controls. */
  id: string;
  /** What the list is, for the paging controls' names. */
  label: string;
  items: readonly T[];
  rowHeight: number;
  fit: boolean;
  flowRows: number;
  renderRow: (item: T) => React.ReactNode;
  rowKey: (item: T) => string;
  /** Column headings above the rows, `headerHeight` tall. */
  header?: React.ReactNode;
  headerHeight?: number;
  /** The full, filtered view: "View all N". */
  viewAll?: { href: string; total?: number } | null;
  empty: React.ReactNode;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [height, setHeight] = useState(0);
  const [page, setPage] = useState(0);
  const prevRef = useRef<HTMLButtonElement>(null);
  const nextRef = useRef<HTMLButtonElement>(null);
  const listRef = useRef<HTMLUListElement>(null);
  /** The paging control that last had focus and has not lost it to something else. */
  const focused = useRef<PagingControl | null>(null);
  const onFocus = (c: PagingControl) => () => { focused.current = c; };
  const onBlur = (e: React.FocusEvent) => { if (e.relatedTarget) focused.current = null; };

  useLayoutEffect(() => {
    if (!fit) return;
    const el = box.current;
    if (!el) return;
    const read = () => setHeight(el.getBoundingClientRect().height);
    read();
    const ro = new ResizeObserver(read);
    ro.observe(el);
    return () => ro.disconnect();
  }, [fit]);

  const total = items.length;
  const fullTotal = Math.max(total, viewAll?.total ?? 0);
  let per: number;
  if (fit) {
    const room = height - headerHeight;
    const all = rowsThatFit(room, rowHeight);
    per = total <= all && fullTotal <= total ? all : rowsThatFit(room - FOOTER_H, rowHeight);
  } else {
    per = flowRows;
  }
  const paged = total > per || fullTotal > total;
  const pg = pageOf(total, Math.max(1, per), page);
  const shown = per <= 0 ? [] : items.slice(pg.start, pg.end);
  const controls = pg.pages > 1 && per > 0;

  useLayoutEffect(() => {
    const had = focused.current;
    const target = focusAfterPage(had, pg.page, controls ? pg.pages : 1);
    if (!target) return;
    // Only when focus is still on that control or already lost to the body, never taken from elsewhere.
    const active = document.activeElement;
    const was = had === 'prev' ? prevRef.current : nextRef.current;
    if (active && active !== document.body && active !== was) { focused.current = null; return; }
    const el = target === 'prev' ? prevRef.current : target === 'next' ? nextRef.current : (listRef.current ?? box.current);
    focused.current = target === 'region' ? null : target;
    el?.focus();
  }, [pg.page, pg.pages, controls]);

  return (
    <div ref={box} tabIndex={-1} className={`${fit ? 'flex min-h-0 flex-1 basis-0 flex-col' : 'flex flex-col'} outline-none`} data-list={id} data-per-page={per} data-total={total}>
      {total === 0 ? empty : (
        <>
          {header && <div className="shrink-0" style={{ height: headerHeight }} aria-hidden="true">{header}</div>}
          <ul ref={listRef} tabIndex={-1} className={`${fit ? 'min-h-0 shrink-0' : ''} outline-none focus-visible:ring-2 focus-visible:ring-ring`} aria-label={label} data-testid={`paging-${id}-region`}>
            {shown.map((it) => (
              <li key={rowKey(it)} className="overflow-hidden border-b last:border-b-0 border-border/60" style={{ height: rowHeight }} data-row>
                {renderRow(it)}
              </li>
            ))}
          </ul>
          {paged && (
            <div className="mt-auto flex shrink-0 items-center gap-2 pt-1 text-xs text-muted-foreground" style={{ height: FOOTER_H }} data-testid={`paging-${id}`}>
              <span aria-live="polite" className="tabular-nums" data-testid={`paging-${id}-label`}>{per <= 0 ? `${total} not shown` : pg.label}</span>
              {controls && (
                <span className="flex items-center gap-1">
                  <button ref={prevRef} type="button" onClick={() => setPage(Math.max(0, pg.page - 1))} disabled={pg.page === 0} onFocus={onFocus('prev')} onBlur={onBlur}
                    aria-label={`Previous page of ${label}`} data-testid={`paging-${id}-prev`}
                    className="inline-flex h-6 w-6 items-center justify-center rounded border hover:bg-muted disabled:cursor-not-allowed disabled:text-muted-foreground/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                    <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                  <button ref={nextRef} type="button" onClick={() => setPage(Math.min(pg.pages - 1, pg.page + 1))} disabled={pg.page >= pg.pages - 1} onFocus={onFocus('next')} onBlur={onBlur}
                    aria-label={`Next page of ${label}`} data-testid={`paging-${id}-next`}
                    className="inline-flex h-6 w-6 items-center justify-center rounded border hover:bg-muted disabled:cursor-not-allowed disabled:text-muted-foreground/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
                    <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </span>
              )}
              {viewAll && (
                <Link href={viewAll.href} className="ml-auto underline-offset-2 hover:text-foreground hover:underline" data-testid={`paging-${id}-all`}>
                  View all{viewAll.total !== undefined ? ` ${viewAll.total}` : ''}
                </Link>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
