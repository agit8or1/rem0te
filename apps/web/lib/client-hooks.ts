'use client';

/**
 * Browser-only values without a set-state-in-effect (0.198.2,
 * web.react-compiler-lint).
 *
 * The console used to read the browser after hydration with
 * `useEffect(() => setX(read()), [])`: correct for hydration, but React 19's
 * compiler rules (eslint-plugin-react-hooks 7, `set-state-in-effect`) refuse
 * it, because it renders twice for one value. These hooks are the one way the
 * app does it now. Each one renders its server value during the server render
 * and hydration, then the browser's, with no mismatch, through
 * useSyncExternalStore.
 */
import { useSyncExternalStore } from 'react';
import { useSearchParams } from 'next/navigation';

const noSubscribe = () => () => {};

/** False in the server render and while hydrating, true after. */
export function useHydrated(): boolean {
  return useSyncExternalStore(noSubscribe, () => true, () => false);
}

/**
 * A browser-only value read once on the client (localStorage, the location,
 * matchMedia), `server` until then. `read` must return a primitive (or the
 * same object each time): useSyncExternalStore compares snapshots with
 * Object.is, and a fresh object every call would never settle.
 */
export function useBrowserValue<T extends string | number | boolean | null | undefined>(read: () => T, server: T): T {
  return useSyncExternalStore(noSubscribe, read, () => server);
}

/**
 * The address's query string ('?a=1', or '' when there is none), '' in the
 * server render and while hydrating, as the effects it replaced read it.
 *
 * Never read `window.location.search` during render instead: on a client-side
 * navigation (a <Link> click) the new page renders before the router updates
 * the address bar, so it still holds the previous page's query. A link to
 * /reports/schedules?report=… then opened an empty form, and a rule group's
 * link to /endpoints?groupId=… listed every computer (found by the browser
 * suite before 0.198.2 merged). Next's useSearchParams is the destination's
 * query during that render, and follows the page's own replaceState.
 */
export function useLocationSearch(): string {
  const params = useSearchParams();
  const hydrated = useHydrated();
  if (!hydrated) return '';
  const s = params?.toString() ?? '';
  return s ? `?${s}` : '';
}

// ── The time, as a value that changes on a schedule ─────────────────────────

// subscribe and getSnapshot are made once per interval and never per render.
// useSyncExternalStore resubscribes whenever subscribe's identity changes; a
// fresh closure each render meant unsubscribe (last one out cleared the time),
// resubscribe, a new Date.now(), a "changed" snapshot, another render — React
// error #185, and the device page fell into its error boundary (found by the
// screen-reader lab before 0.198.2 merged). The time is also never cleared on
// unsubscribe: a value that changes while nothing ticks is the same loop.
interface Clock {
  now: number;
  subs: Set<() => void>;
  timer: ReturnType<typeof setInterval> | null;
  subscribe: (onChange: () => void) => () => void;
  get: () => number;
}
const clocks = new Map<number, Clock>();
const clockOf = (ms: number): Clock => {
  const had = clocks.get(ms);
  if (had) return had;
  const c: Clock = {
    now: Date.now(),
    subs: new Set(),
    timer: null,
    subscribe: (onChange) => {
      c.subs.add(onChange);
      if (!c.timer) {
        c.timer = setInterval(() => { c.now = Date.now(); for (const f of c.subs) f(); }, ms);
        // Back from idle with an old reading: tick once now, outside render.
        if (Date.now() - c.now >= ms) { c.now = Date.now(); queueMicrotask(() => { for (const f of c.subs) f(); }); }
      }
      return () => {
        c.subs.delete(onChange);
        if (c.subs.size === 0 && c.timer) { clearInterval(c.timer); c.timer = null; }
      };
    },
    get: () => c.now,
  };
  clocks.set(ms, c);
  return c;
};
const serverNow = () => null;

/**
 * The current time in ms, refreshed every `intervalMs` while any component
 * uses it; null in the server render and while hydrating. For ages ("4 min
 * ago") and comparisons against now, which may not call Date.now() during
 * render (`purity`). Every component on one interval shares one timer and sees
 * the same instant.
 */
export function useNow(intervalMs = 30_000): number | null {
  const c = clockOf(intervalMs);
  return useSyncExternalStore<number | null>(c.subscribe, c.get, serverNow);
}
