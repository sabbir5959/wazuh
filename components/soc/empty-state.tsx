import type { ReactNode } from 'react';

export function EmptyState({
  title,
  description,
  action
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-white/10 bg-surface/90 p-6 text-slate-300 shadow-panel">
      <div className="text-base font-semibold text-white">{title}</div>
      <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-400">{description}</p>
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}
