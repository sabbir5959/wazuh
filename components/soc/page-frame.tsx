import type { ReactNode } from 'react';

export function PageFrame({
  eyebrow,
  title,
  description,
  actions,
  children
}: {
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="space-y-5">
      <header className="flex flex-col gap-4 border-b border-white/10 pb-4 xl:flex-row xl:items-end xl:justify-between">
        <div className="min-w-0 space-y-1">
          {eyebrow ? <div className="text-sm font-medium text-brand-300">{eyebrow}</div> : null}
          <h1 className="text-2xl font-semibold tracking-tight text-white">{title}</h1>
          {description ? <p className="max-w-4xl text-sm text-slate-400">{description}</p> : null}
        </div>
        {actions}
      </header>
      {children}
    </div>
  );
}
