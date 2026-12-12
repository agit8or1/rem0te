import type { Metadata } from 'next';
import { headers } from 'next/headers';
import './globals.css';
import { QueryProvider } from '@/components/providers/query-provider';
import { Toaster } from '@/components/ui/toaster';
import { ConfirmProvider } from '@/components/providers/confirm-provider';
import { ThemeProvider } from '@/lib/theme-provider';
import { HydrationMarker } from '@/components/providers/hydration-marker';


// 0.85.1: every tab used to say "Reboot Remote", the product's old name. A
// page that sets its own title (Documentation) now reads "Documentation · Rem0te".
export const metadata: Metadata = {
  title: { default: 'Rem0te', template: '%s · Rem0te' },
  description: 'Remote support and RMM for MSPs',
};

// 0.192.1 (sec.csp-nonce): the theme script carries this request's nonce
// from proxy.ts, as every script Next renders does. Reading the request's
// headers renders every page per request, which a nonce requires.
export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const nonce = (await headers()).get('x-nonce') ?? undefined;
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        {/* Apply stored theme before paint to avoid flash */}
        <script
          nonce={nonce}
          dangerouslySetInnerHTML={{
            __html: `(function(){try{var t=localStorage.getItem('theme');var d=document.documentElement;if(t==='dark'||(t!=='light'&&window.matchMedia('(prefers-color-scheme: dark)').matches)){d.classList.add('dark')}}catch(e){}})()`,
          }}
        />
      </head>
      <body>
        <ThemeProvider>
          <QueryProvider>
            <ConfirmProvider>{children}</ConfirmProvider>
            <Toaster />
            <HydrationMarker />
          </QueryProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}
