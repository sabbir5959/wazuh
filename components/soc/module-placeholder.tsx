import Link from 'next/link';
import { ArrowRight, ShieldAlert } from 'lucide-react';
import { PageFrame } from './page-frame';

type ModulePlaceholderProps = {
  title: string;
  description: string;
  primaryLink?: { href: string; label: string };
  bullets?: string[];
};

export function ModulePlaceholder({ title, description, primaryLink, bullets = [] }: ModulePlaceholderProps) {
  return (
    <PageFrame
      eyebrow="SOC Dashboard"
      title={title}
      description={description}
      actions={
        <div className="rounded-lg border border-white/10 bg-white/[0.03] p-4 text-sm text-slate-400">
          <div className="flex items-center gap-2 text-sm text-brand-300">
            <ShieldAlert className="h-4 w-4" />
            Routing ready
          </div>
          <div className="mt-2 text-slate-200">Dedicated page in the SOC Dashboard shell</div>
          {primaryLink ? (
            <Link href={primaryLink.href} className="mt-4 inline-flex items-center gap-2 text-sm text-brand-200 hover:text-brand-100">
              {primaryLink.label}
              <ArrowRight className="h-4 w-4" />
            </Link>
          ) : null}
        </div>
      }
    >
      <section className="grid gap-4 xl:grid-cols-[1.2fr_0.8fr]">
        <div className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel">
          <div className="text-base font-semibold text-white">Module scaffold</div>
          <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-400">
            This page route is now dedicated to {title}. The data-backed implementation will be layered in on top of this route without changing the shell or the navigation model.
          </p>
          {bullets.length > 0 ? (
            <ul className="mt-4 space-y-2 text-sm text-slate-300">
              {bullets.map((item) => (
                <li key={item} className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-3">
                  {item}
                </li>
              ))}
            </ul>
          ) : null}
        </div>

        <div className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel">
          <div className="text-base font-semibold text-white">What comes next</div>
          <div className="mt-3 space-y-3 text-sm text-slate-400">
            <div className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-3">Dedicated dashboard and events view</div>
            <div className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-3">Server-side Wazuh data source integration</div>
            <div className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-3">Module-specific filters and detail drawers</div>
          </div>
        </div>
      </section>
    </PageFrame>
  );
}
