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
    <div className="rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel">
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="text-sm text-slate-500">{label}</div>
          <div className="mt-3 text-2xl font-semibold text-white">{value}</div>
          {hint ? <div className="mt-2 text-sm text-slate-500">{hint}</div> : null}
        </div>
        <div className={`rounded-md border px-3 py-3 ${accent}`}>
          <Icon className="h-5 w-5" />
        </div>
      </div>
    </div>
  );
}
