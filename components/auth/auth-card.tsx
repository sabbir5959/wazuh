import { Activity, FileSearch, Lock, Radar, ShieldCheck, ShieldAlert } from 'lucide-react';
import { PAYNEXT_BRAND } from '@/lib/paynext-brand';

export const AUTH_FIELD = 'mt-1 w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 text-sm text-slate-100 outline-none transition placeholder:text-slate-600 focus:border-brand-500/60 focus:ring-2 focus:ring-brand-500/20';

const CAPABILITIES = [
  { icon: ShieldAlert, label: 'Threat detection' },
  { icon: Activity, label: 'Incident response' },
  { icon: FileSearch, label: 'File integrity' },
  { icon: Radar, label: 'Vulnerability watch' }
];

// Decorative radar: static rings plus a rotating sweep and a few pulsing contacts.
const BLIPS = [
  { top: '28%', left: '62%', delay: '0s' },
  { top: '64%', left: '30%', delay: '1.2s' },
  { top: '42%', left: '22%', delay: '2.1s' },
  { top: '70%', left: '68%', delay: '0.6s' }
];

function RadarScope() {
  return (
    <div className="relative aspect-square w-full max-w-[19rem]" aria-hidden="true">
      <div className="absolute inset-0 rounded-full border border-brand-500/25 bg-brand-500/[0.03] shadow-[0_0_80px_-20px_rgb(var(--brand-500)/0.45)]" />
      <div className="absolute inset-[16%] rounded-full border border-brand-500/20" />
      <div className="absolute inset-[33%] rounded-full border border-brand-500/15" />
      <div className="absolute inset-[46%] rounded-full bg-brand-500/30" />
      <div className="absolute inset-x-0 top-1/2 h-px bg-brand-500/15" />
      <div className="absolute inset-y-0 left-1/2 w-px bg-brand-500/15" />
      <div className="auth-sweep absolute inset-0 rounded-full" />
      {BLIPS.map((blip) => (
        <span key={blip.top + blip.left} className="absolute h-2 w-2 -translate-x-1/2 -translate-y-1/2" style={{ top: blip.top, left: blip.left }}>
          <span className="auth-blip absolute inset-0 rounded-full bg-brand-400" style={{ animationDelay: blip.delay }} />
          <span className="absolute inset-0 rounded-full bg-brand-300" />
        </span>
      ))}
    </div>
  );
}

/** Split sign-in layout (used by the sign-in and change-password pages, shown without the sidebar). */
export function AuthCard({ title, subtitle, children }: { title: string; subtitle?: string; children: React.ReactNode }) {
  return (
    <div className="relative min-h-screen overflow-hidden bg-canvas">
      <div className="auth-grid pointer-events-none absolute inset-0" aria-hidden="true" />
      <div className="pointer-events-none absolute -left-40 top-1/4 h-[28rem] w-[28rem] rounded-full bg-brand-500/10 blur-3xl" aria-hidden="true" />
      <div className="pointer-events-none absolute -right-32 bottom-0 h-[24rem] w-[24rem] rounded-full bg-sky-500/10 blur-3xl" aria-hidden="true" />

      <div className="relative mx-auto grid min-h-screen max-w-6xl items-center gap-12 px-4 py-10 lg:grid-cols-[1.1fr_1fr] lg:px-8">
        {/* Left: brand + scope (large screens only) */}
        <section className="hidden flex-col gap-8 lg:flex">
          <div>
            <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 font-mono text-[11px] uppercase tracking-[0.18em] text-emerald-300">
              <span className="relative flex h-2 w-2"><span className="auth-blip absolute inset-0 rounded-full bg-emerald-400" /><span className="relative h-2 w-2 rounded-full bg-emerald-400" /></span>
              Monitoring active
            </div>
            <h2 className="mt-5 text-4xl font-semibold leading-tight tracking-tight text-white">
              {PAYNEXT_BRAND.platformSubtitle}
            </h2>
            <p className="mt-3 max-w-md text-base text-slate-400">{PAYNEXT_BRAND.introSubtitle}</p>
          </div>

          <div className="flex items-center gap-8">
            <RadarScope />
            <ul className="space-y-3">
              {CAPABILITIES.map(({ icon: Icon, label }) => (
                <li key={label} className="flex items-center gap-3 text-sm text-slate-300">
                  <span className="flex h-8 w-8 items-center justify-center rounded-md border border-brand-500/25 bg-brand-500/10 text-brand-300"><Icon className="h-4 w-4" /></span>
                  {label}
                </li>
              ))}
            </ul>
          </div>

          <div className="max-w-md rounded-md border border-white/10 bg-slate-950/60 px-4 py-3 font-mono text-xs leading-6 text-slate-500">
            <div><span className="text-brand-400">soc@gateway</span>:~$ verify --channel</div>
            <div><span className="text-emerald-400">[ok]</span> gateway online</div>
            <div><span className="text-emerald-400">[ok]</span> access restricted to authorised staff</div>
            <div><span className="text-yellow-400">[..]</span> awaiting operator credentials<span className="auth-cursor ml-1 inline-block h-3.5 w-2 translate-y-0.5 bg-brand-400" /></div>
          </div>
        </section>

        {/* Right: the form */}
        <section className="mx-auto w-full max-w-md">
          <div className="mb-6 flex items-center justify-center gap-3 lg:justify-start">
            <span className="flex h-10 w-10 items-center justify-center rounded-lg border border-brand-500/30 bg-brand-500/10 shadow-[0_0_24px_-6px_rgb(var(--brand-500)/0.6)]">
              <ShieldCheck className="h-5 w-5 text-brand-300" />
            </span>
            <div>
              <div className="text-lg font-semibold leading-tight text-white">{PAYNEXT_BRAND.platformName}</div>
              <div className="font-mono text-[11px] uppercase tracking-[0.2em] text-slate-500">Secure access</div>
            </div>
          </div>

          <div className="relative rounded-xl border border-white/10 bg-surface/80 p-7 shadow-panel backdrop-blur">
            <div className="absolute inset-x-8 -top-px h-px bg-gradient-to-r from-transparent via-brand-400/80 to-transparent" aria-hidden="true" />
            <span className="absolute left-0 top-0 h-4 w-4 rounded-tl-xl border-l-2 border-t-2 border-brand-500/60" aria-hidden="true" />
            <span className="absolute bottom-0 right-0 h-4 w-4 rounded-br-xl border-b-2 border-r-2 border-brand-500/60" aria-hidden="true" />
            <h1 className="text-xl font-semibold text-white">{title}</h1>
            {subtitle ? <p className="mt-1 text-sm text-slate-400">{subtitle}</p> : null}
            <div className="mt-6">{children}</div>
          </div>

          <p className="mt-5 flex flex-wrap items-center justify-center gap-1.5 text-center font-mono text-[11px] uppercase tracking-[0.12em] text-slate-600">
            <Lock className="h-3 w-3" />Authorised staff only · activity is logged
          </p>
        </section>
      </div>
    </div>
  );
}
