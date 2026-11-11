import Link from 'next/link';
import { Lock } from 'lucide-react';

export const metadata = { title: 'No access · SOC Dashboard' };

export default function Page() {
  return (
    <div className="mx-auto mt-16 max-w-lg rounded-lg border border-white/10 bg-surface/90 p-6 text-center shadow-panel">
      <Lock className="mx-auto h-8 w-8 text-slate-500" />
      <h1 className="mt-3 text-xl font-semibold text-white">Your role cannot open this page</h1>
      <p className="mt-2 text-sm text-slate-400">The sidebar shows only the pages your role allows. If you need this one, ask an administrator to change your role.</p>
      <Link href="/" className="mt-5 inline-block rounded-md border border-white/10 bg-white/[0.04] px-4 py-2 text-sm text-slate-200 hover:bg-white/[0.08]">Go to my home page</Link>
    </div>
  );
}
