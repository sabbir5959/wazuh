import type { LucideIcon } from 'lucide-react';
import type { ReactNode } from 'react';
import { HelpTip } from '@/components/soc/help-tip';

// Shared look for the Report Settings cards, so every block on that page reads the same way:
// icon + title + a "?" with the one-line explanation + an on/off badge, then the controls.

export const cardField = 'mt-1 w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40';
export const cardSelect = cardField;
export const saveButton = 'inline-flex items-center gap-2 rounded-md bg-brand-500 px-4 py-2 text-sm font-medium text-[#04141b] hover:bg-brand-600 disabled:opacity-60';
export const secondaryButton = 'inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.04] px-4 py-2 text-sm text-slate-200 hover:bg-white/[0.08] disabled:opacity-50';

const STATE_CLASS = {
  on: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  off: 'border-white/10 bg-white/[0.04] text-slate-400',
  warn: 'border-amber-500/30 bg-amber-500/10 text-amber-200'
} as const;

export type CardState = { tone: keyof typeof STATE_CLASS; label: string };

export function SettingsCard({ icon: Icon, title, help, state, children }: { icon: LucideIcon; title: string; /** What this card sets up; it sits behind a "?" so the page stays short. */ help: string; state?: CardState; children: ReactNode }) {
  return (
    <section className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel">
      <div className="flex items-start gap-3">
        <Icon className="mt-0.5 h-5 w-5 shrink-0 text-brand-300" />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-semibold text-white">{title}</h2>
            <HelpTip text={help} />
            {state ? <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${STATE_CLASS[state.tone]}`}>{state.label}</span> : null}
          </div>
        </div>
      </div>
      <div className="mt-4 space-y-4">{children}</div>
    </section>
  );
}
