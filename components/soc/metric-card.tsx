import type { LucideIcon } from 'lucide-react';

export function MetricCard({
  label,
  value,
  hint,
  icon: Icon,
  accent = 'border-brand-500/20 bg-brand-500/10 text-brand-200'
}: {
  label: string;
  value: string | number;
  hint?: string;
  icon: LucideIcon;
  accent?: string;
}) {
  return (
    <div className="min-w-0 rounded-lg border border-white/10 bg-surface/90 p-3 shadow-panel sm:p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="text-sm text-slate-500">{label}</div>
          <div className="mt-3 text-xl font-semibold sm:text-2xl text-white">{value}</div>
          {hint ? <div className="mt-2 text-xs text-slate-500 sm:text-sm">{hint}</div> : null}
        </div>
        <div className={`shrink-0 rounded-md border p-2 sm:p-3 ${accent}`}>
          <Icon className="h-4 w-4 sm:h-5 sm:w-5" />
        </div>
      </div>
    </div>
  );
}
