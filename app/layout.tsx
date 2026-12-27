import type { Metadata } from 'next';
import './globals.css';
import { PAYNEXT_BRAND } from '@/lib/paynext-brand';
import { SocShell } from '@/components/soc/soc-shell';
import { ConfirmHost } from '@/components/soc/confirm-dialog';

export const metadata: Metadata = {
  title: PAYNEXT_BRAND.pageTitle,
  description: PAYNEXT_BRAND.pageDescription,
  applicationName: PAYNEXT_BRAND.platformName,
  keywords: ['SOC Dashboard', 'Security Operations Center', 'Wazuh', 'SIEM']
  // The tab icon comes from app/icon.svg (Next.js file convention).
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" data-theme="dark" suppressHydrationWarning>
      <head>
        {/* Apply the saved theme before first paint to avoid a dark/light flash. */}
        <script
          dangerouslySetInnerHTML={{
            __html: "try{var t=localStorage.getItem('paynext-soc-theme');if(t==='light'||t==='dark')document.documentElement.dataset.theme=t}catch(e){}"
          }}
        />
      </head>
      {/* No -webkit-font-smoothing: antialiased. It thins every stroke, and on a dark console that
          is the difference between a label being readable at a glance and looking washed out —
          which is what the sidebar suffered from. */}
      <body className="bg-bg text-text">
        <SocShell>{children}</SocShell>
        <ConfirmHost />
      </body>
    </html>
  );
}
