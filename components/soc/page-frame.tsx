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
      {actions || help ? (
        <header className={`flex flex-wrap items-center justify-end gap-3 border-b border-white/10 pb-4 ${hideHeaderInPrint ? 'print:hidden' : ''}`}>
          {help ? <HelpTip text={help} className="mr-auto print:hidden" /> : null}
          {actions}
        </header>
      ) : null}
      {children}
    </div>
  );
}
