/**
 * The console's Content-Security-Policy is no longer a static header here
 * (0.192.1, sec.csp-nonce). proxy.ts sends it on every page it matches, with
 * a fresh nonce per request, so script-src has no 'unsafe-inline'
 * (lib/csp.ts holds the policy and the reasons for what it keeps). /assist is
 * neither matched by the proxy nor given a policy here: the API serves the
 * tray's chat page with its own, stricter one (§55).
 */

/** @type {import('next').NextConfig} */
const nextConfig = {
  output: 'standalone',
  // `X-Powered-By: Next.js` tells a scanner which advisories to try first.
  poweredByHeader: false,
  async rewrites() {
    return [
      {
        // The tray's chat page (0.36), served by the API: /assist/* here is
        // /api/v1/assist/* there, so its cookie (Path=/assist) is scoped to
        // the page and never sent to the console or the API's other routes.
        source: '/assist/:path*',
        destination: `${process.env.INTERNAL_API_URL ?? 'http://localhost:3001'}/api/v1/assist/:path*`,
      },
      {
        source: '/api/:path*',
        destination: `${process.env.INTERNAL_API_URL ?? 'http://localhost:3001'}/api/:path*`,
      },
    ];
  },
};

module.exports = nextConfig;
