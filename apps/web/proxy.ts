import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import { consoleCsp, newNonce } from './lib/csp';

// The console's one authentication gate. Next 16 renamed the `middleware`
// file convention to `proxy` (0.177: this was apps/web/middleware.ts, and
// `next build` warned that the old name is deprecated). Only the file and the
// function's name moved: the two public lists, the decision and the matcher
// are unchanged. A proxy runs on the Node.js runtime (Next 16 offers no
// other), and it must not set `runtime`, which Next refuses in this file.

// `/support/` (with the slash) is the customer side of support requests: an
// intake form reached by a business's link and a status page reached by a
// request's own token. With the slash, deliberately: `/support-requests` is the
// signed-in queue and must not match.
//
// `/assist/` (0.36) is the tray's chat page for the person at a managed
// computer. It holds no portal session and reads none: its only credential
// is its own /assist cookie, which the API checks.
const PUBLIC_PREFIXES = ['/login', '/mfa', '/api/', '/_next/', '/favicon.ico', '/support/', '/assist/'];

// `/quick` is the public "I need remote support" page. It must stay reachable
// without an account — requiring one to receive a support session would defeat
// the point — and it exposes nothing from the console.
//
// Matched exactly, NOT as a prefix: `/quick-connect` and `/quickstart` are
// signed-in pages and a prefix match would quietly open them up.
// `/download` is the public client-download page. Exact, not a prefix: as a
// prefix it also matched `/downloads`, the signed-in page — the very mistake
// this list already knew to avoid for `/quick`.
// `/verify-email` (0.34) is where an email recipient confirms their address;
// they have no account. The page only posts the token the link carries.
// `/accept-invite` (0.166, §157) is where an invited person sets their first
// password; they have no session. Exact, never a prefix. The page only posts
// the token the link carries.
const PUBLIC_EXACT = ['/quick', '/download', '/verify-email', '/accept-invite'];

// 0.192.1 (sec.csp-nonce): every page this proxy matches gets the console's
// CSP with a fresh nonce. It goes on the request, where Next reads it and puts
// the nonce on every script it renders (the root layout reads x-nonce for its
// theme script), and on the response, where the browser enforces it. /assist
// is not matched: the API serves it with its own stricter policy (§55).
function withCsp(request: NextRequest): { next: () => NextResponse; csp: string } {
  const nonce = newNonce();
  const csp = consoleCsp(nonce);
  const headers = new Headers(request.headers);
  headers.set('x-nonce', nonce);
  headers.set('content-security-policy', csp);
  return {
    csp,
    next: () => {
      const res = NextResponse.next({ request: { headers } });
      res.headers.set('Content-Security-Policy', csp);
      return res;
    },
  };
}

export function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const page = withCsp(request);

  // Allow public paths
  if (PUBLIC_EXACT.includes(pathname) || PUBLIC_PREFIXES.some((p) => pathname.startsWith(p))) {
    return page.next();
  }

  // Check for access token cookie
  const token = request.cookies.get('access_token')?.value;
  if (!token) {
    const loginUrl = new URL('/login', request.url);
    // Path AND query. Dropping the query was silently fine while every
    // protected route carried its state in the path, and broke the moment one
    // did not: a Tactical RMM URL Action is nothing but query string, so a
    // technician without a session signed in and arrived at /trmm with no
    // hostname to look up — the exact first-launch case the integration is for.
    loginUrl.searchParams.set('returnTo', pathname + request.nextUrl.search);
    const res = NextResponse.redirect(loginUrl);
    res.headers.set('Content-Security-Policy', page.csp);
    return res;
  }

  return page.next();
}

export const config = {
  // world-basemap.json and world-basemap-detail.json are the dashboard map's
  // country and state geometry — the second fetched only once someone zooms in
  // far enough to see the difference. Public domain geometry, nothing to gate.
  // Both matched exactly rather than by prefix — this proxy is the app's
  // only auth gate, and a bare prefix would also exempt
  // /world-basemap<anything>.
  //
  // docs-img holds the documentation screenshots. They are served from public/
  // and are the same images already published in the repository, so gating them
  // buys nothing and costs a proxy round trip per image on a page that has
  // a lot of them.
  //
  // `api/` and `assist/` (0.44) are rewritten to the API, which authenticates
  // them itself, and the gate already let them through untouched
  // (PUBLIC_PREFIXES). They are excluded here as well because a request the
  // proxy matches has its body buffered and cut at 10 MB (Next's default
  // `experimental.proxyClientMaxBodySize`) — a
  // 10 MB chat attachment plus its multipart framing is over that, and reached
  // the API truncated. Not matching them changes nothing else. §167 holds this
  // exclusion. On Next 16 it is not enough by itself: the rewrite also
  // forwards the body through the same 10 MB clone, matched or not (found in
  // 0.177). So from 0.190 Caddy sends `/assist/*` straight to the API, as it
  // always sent `/api/*` (deploy/caddy/Caddyfile, install.sh), and neither
  // reaches this server in production; the rewrites remain for a server
  // without Caddy in front (ops.next-rewrite-body-limit).
  matcher: ['/((?!_next/static|_next/image|docs-img|favicon.ico|world\\-basemap\\.json|world\\-basemap\\-detail\\.json|api/|assist/).*)'],
};
