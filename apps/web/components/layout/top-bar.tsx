'use client';

/**
 * The bar above every signed-in page (0.33; 0.87 Compass).
 *
 * Left to right: the menu button (below `md` it opens the drawer; from `md`
 * up it collapses the sidebar to its icon rail), breadcrumbs, the customer
 * the person is working in, global search (Ctrl+K / ⌘K from anywhere),
 * quick actions, favourites and recent items, critical alerts, pending
 * approvals (0.112, only when something waits), the chat
 * inbox (0.44), task progress (0.52), help and the profile menu.
 *
 * 48 px tall. Below `sm` the search button shrinks to an icon and the
 * breadcrumbs and labels drop out, so nothing wraps at 390 px.
 */
import { useEffect, useRef, useState } from 'react';
import { Menu, PanelLeftClose, PanelLeftOpen, Search } from 'lucide-react';
import { CommandPalette } from '@/components/search/command-palette';
import { ChatInbox } from '@/components/chat/chat-inbox';
import { TaskWatcher } from '@/components/tasks/task-watcher';
import { usePermissions } from '@/lib/auth';
import { useIsMac, useNavigation } from '@/lib/navigation';
import { cn } from '@/lib/utils';
import { NAV_DRAWER_ID, useNavDrawer } from './nav-drawer';
import { AlertsBell, Breadcrumbs, ContextSelector, FavoritesMenu, HelpLink, PendingApprovals, ProfileMenu, QuickActions, headerButton } from './header-menus';

export function TopBar() {
  const { user } = usePermissions();
  const [open, setOpen] = useState(false);
  // Where focus was when search opened, so closing it puts focus back there
  // (UX P1-17: it fell to the page body, and a keyboard user started over).
  const returnTo = useRef<HTMLElement | null>(null);
  const mac = useIsMac();
  // Destructured (0.198.2): the trigger's ref apart from the values render reads.
  const { triggerRef: drawerTriggerRef, open: drawerOpen, setOpen: setDrawerOpen } = useNavDrawer();
  const { prefs, setPrefs } = useNavigation();

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setOpen((v) => {
          if (!v) returnTo.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
          return !v;
        });
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  if (!user) return null;
  const collapsed = prefs.sidebarCollapsed;
  return (
    <header className="relative z-30 flex h-12 shrink-0 items-center gap-1.5 border-b bg-background/95 px-3 backdrop-blur supports-[backdrop-filter]:bg-background/80 md:px-4" data-testid="top-bar">
      <button
        type="button"
        ref={drawerTriggerRef}
        onClick={() => setDrawerOpen(true)}
        aria-label="Open menu"
        aria-haspopup="dialog"
        aria-expanded={drawerOpen}
        aria-controls={drawerOpen ? NAV_DRAWER_ID : undefined}
        data-testid="nav-drawer-trigger"
        className={cn(headerButton, 'w-8 px-0 md:hidden')}
      >
        <Menu className="h-5 w-5" aria-hidden="true" />
      </button>
      <button
        type="button"
        onClick={() => setPrefs({ sidebarCollapsed: !collapsed })}
        aria-label={collapsed ? 'Expand the menu' : 'Collapse the menu to icons'}
        aria-pressed={collapsed}
        title={collapsed ? 'Expand the menu' : 'Collapse the menu'}
        data-testid="sidebar-toggle"
        className={cn(headerButton, 'hidden w-8 px-0 md:flex')}
      >
        {collapsed ? <PanelLeftOpen className="h-[18px] w-[18px]" aria-hidden="true" /> : <PanelLeftClose className="h-[18px] w-[18px]" aria-hidden="true" />}
      </button>
      <Breadcrumbs />
      <ContextSelector />
      <div className="flex min-w-0 flex-1 justify-center px-1">
        <button
          type="button"
          onClick={(e) => { returnTo.current = e.currentTarget; setOpen(true); }}
          aria-haspopup="dialog"
          aria-keyshortcuts="Control+K Meta+K"
          data-testid="global-search-trigger"
          className="flex h-8 w-full min-w-0 max-w-md items-center gap-2 rounded-md border bg-muted/40 px-2.5 text-sm text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <Search className="h-4 w-4 shrink-0" aria-hidden="true" />
          {/* 0.100.1: the visible words are the name (WCAG 2.5.3, axe 4.14's
              label-content-name-mismatch); on a phone only the icon shows, so the
              word is there for screen readers. The shortcut is aria-keyshortcuts. */}
          <span className="sr-only sm:hidden">Search</span>
          {/* Short below lg: at 820 px the long text was cut to "S…" beside the shortcut. */}
          <span className="hidden truncate sm:inline lg:hidden">Search</span>
          <span className="hidden truncate lg:inline">Search devices, customers, pages…</span>
          <kbd aria-hidden="true" className="ml-auto hidden shrink-0 rounded border bg-background px-1.5 py-0.5 font-mono text-xs lg:inline">{mac ? '⌘K' : 'Ctrl K'}</kbd>
        </button>
      </div>
      <div className="flex shrink-0 items-center gap-0.5">
        <span className="hidden sm:contents"><QuickActions /></span>
        <FavoritesMenu />
        <span className="hidden sm:contents"><AlertsBell /></span>
        <span className="hidden sm:contents"><PendingApprovals /></span>
        <ChatInbox />
        <TaskWatcher />
        <span className="hidden sm:contents"><HelpLink /></span>
        <ProfileMenu />
      </div>
      <CommandPalette open={open} onOpenChange={setOpen} returnFocusTo={returnTo} />
    </header>
  );
}
