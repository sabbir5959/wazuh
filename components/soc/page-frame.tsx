import type { ReactNode } from 'react';
import { HelpTip } from './help-tip';

export function PageFrame({
  eyebrow,
  title,
  help,
  actions,
  hideHeaderInPrint = false,
  children
}: {
  eyebrow?: string;
  title: string;
  /** Only when the page needs a word of explanation: it sits behind a "?" next to the title. */
  help?: string;
  actions?: ReactNode;
  /** Pages with their own printable header (Reports) leave the page title off paper. */
  hideHeaderInPrint?: boolean;
  children: ReactNode;
}) {
  return (
    <div className="space-y-5">
      <header className={`flex flex-col gap-4 border-b border-white/10 pb-4 xl:flex-row xl:items-end xl:justify-between ${hideHeaderInPrint ? 'print:hidden' : ''}`}>
        <div className="min-w-0 space-y-1">
          {eyebrow ? <div className="text-sm font-medium text-brand-300">{eyebrow}</div> : null}
          <div className="flex items-center gap-2">
            <h1 className="text-xl font-semibold sm:text-2xl tracking-tight text-white">{title}</h1>
            {help ? <HelpTip text={help} className="print:hidden" /> : null}
          </div>
        </div>
        {actions}
      </header>
      {children}
    </div>
  );
}
