'use client';

import { useState } from 'react';
import Link from 'next/link';
import { Activity, Clock, MapPin, Siren } from 'lucide-react';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Definition } from '@/components/dashboard/definition';
import { BOTTOM_TABS, chooseTab, type BottomTab } from '@/lib/dashboard-layout';
import type { DefinitionEntry } from '@/lib/dashboard-panels';
import { useBrowserValue } from '@/lib/client-hooks';

export interface TabSpec {
  id: BottomTab;
  title: string;
  def: DefinitionEntry;
  defId: string;
  /** The tab's own page, for "View all" and for the short-window buttons. Locations has none: it opens in a dialog. */
  href?: string;
  hrefLabel?: string;
  testId: string;
  body: React.ReactNode;
}

const ICON: Record<BottomTab, React.ComponentType<{ className?: string }>> = { activity: Activity, alerts: Siren, devices: Clock, locations: MapPin };

/**
 * The last tab a person chose, per person and per browser (0.129). Kept in
 * localStorage: a presentation convenience, never a permission, and the page
 * works without it (private windows, blocked storage).
 */
const storeKey = (userId: string | null | undefined) => `rem0te.dashboard.tab:${userId ?? 'anon'}`;
function readTab(userId: string | null | undefined): string | null {
  try { return window.localStorage.getItem(storeKey(userId)); } catch { return null; }
}
function writeTab(userId: string | null | undefined, tab: BottomTab) {
  try { window.localStorage.setItem(storeKey(userId), tab); } catch { /* storage refused: the choice lasts this visit */ }
}

/**
 * Activity | Alerts | Recent devices | Locations, along the bottom (0.129).
 * Radix tabs: a tablist with arrow keys, each tab controlling its panel.
 * Only the open tab is mounted, so the map is drawn (and measures itself)
 * only when Locations is open. With too little height for a panel
 * (`links`), each tab is a button to its page instead, Locations a dialog.
 */
export function BottomTabs({ tabs, userId, mode, height }: { tabs: TabSpec[]; userId: string | null | undefined; mode: 'tabs' | 'links'; height: number | null }) {
  const ids = BOTTOM_TABS.filter((t) => tabs.some((x) => x.id === t));
  // The stored choice is read after mount: the server render cannot see it.
  // 0.198.2: read without an effect; a tab picked here then wins.
  const stored = useBrowserValue(() => readTab(userId), null);
  const [tab, setTab] = useState<BottomTab | null>(null);
  const [mapOpen, setMapOpen] = useState(false);

  if (ids.length === 0) return null;
  const active = chooseTab(tab ?? stored, ids)!;

  if (mode === 'links') {
    const loc = tabs.find((t) => t.id === 'locations');
    return (
      <nav aria-label="More on the dashboard" className="flex shrink-0 flex-wrap items-center gap-2 rounded-lg border bg-card px-3 py-2" data-testid="dashboard-bottom" data-mode="links">
        <span className="text-xs text-muted-foreground">Not enough room for these here:</span>
        {tabs.map((t) => {
          const Icon = ICON[t.id];
          const cls = 'inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-sm hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
          return t.href ? (
            <Link key={t.id} href={t.href} className={cls} data-testid={`dashboard-tab-${t.id}`}><Icon className="h-3.5 w-3.5" aria-hidden="true" />{t.title}</Link>
          ) : (
            <button key={t.id} type="button" className={cls} onClick={() => setMapOpen(true)} data-testid={`dashboard-tab-${t.id}`}><Icon className="h-3.5 w-3.5" aria-hidden="true" />{t.title}</button>
          );
        })}
        {loc && (
          <Dialog open={mapOpen} onOpenChange={setMapOpen}>
            <DialogContent className="flex h-[min(80vh,640px)] max-w-4xl flex-col">
              <DialogHeader>
                <DialogTitle>{loc.title}</DialogTitle>
                <DialogDescription>{loc.def.counts}</DialogDescription>
              </DialogHeader>
              <div className="flex min-h-0 flex-1 flex-col">{loc.body}</div>
            </DialogContent>
          </Dialog>
        )}
      </nav>
    );
  }

  return (
    <Tabs value={active} onValueChange={(v) => { setTab(v as BottomTab); writeTab(userId, v as BottomTab); }}
      className="flex shrink-0 flex-col rounded-lg border bg-card text-card-foreground shadow-sm"
      style={height ? { height } : undefined} data-testid="dashboard-bottom" data-mode="tabs" data-tab={active}>
      <div className="flex shrink-0 items-center gap-2 px-3 pt-2">
        <TabsList className="h-8 p-0.5" aria-label="Activity, alerts, recent devices and locations">
          {tabs.map((t) => {
            const Icon = ICON[t.id];
            return (
              <TabsTrigger key={t.id} value={t.id} className="h-7 gap-1.5 px-2.5 text-sm" data-testid={`dashboard-tab-${t.id}`}>
                <Icon className="h-3.5 w-3.5" aria-hidden="true" />{t.title}
              </TabsTrigger>
            );
          })}
        </TabsList>
        {tabs.filter((t) => t.id === active).map((t) => (
          <span key={t.id} className="ml-auto flex items-center gap-1 text-xs text-muted-foreground">
            <Definition d={t.def} testId={t.defId} />
            {t.href && <Link href={t.href} className="hover:text-foreground hover:underline">{t.hrefLabel ?? 'View all'}</Link>}
          </span>
        ))}
      </div>
      {tabs.map((t) => (
        <TabsContent key={t.id} value={t.id} className={`mt-0 min-h-0 flex-col px-3 pb-2 pt-1 data-[state=active]:flex ${height ? 'flex-1' : 'min-h-[300px]'}`} data-testid={t.testId}>
          {t.body}
        </TabsContent>
      ))}
    </Tabs>
  );
}
