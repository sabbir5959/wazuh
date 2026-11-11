"use client";

import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Info, Trash2, type LucideIcon } from 'lucide-react';

// Themed replacement for window.confirm / window.alert. Call `confirmDialog({...})` from anywhere
// (it resolves to true/false) and `alertDialog({...})` for a one-button notice; <ConfirmHost/> is
// mounted once in the root layout and renders whichever request is open.

export type DialogTone = 'danger' | 'warning' | 'info';

type Options = {
  title: string;
  message?: React.ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  tone?: DialogTone;
};

type Request = Options & { id: number; alertOnly: boolean; resolve: (ok: boolean) => void };

let nextId = 1;
let show: ((request: Request) => void) | null = null;

function open(options: Options, alertOnly: boolean) {
  return new Promise<boolean>((resolve) => {
    // Without a host (should not happen) fall back to the browser dialog rather than blocking.
    if (!show) {
      const text = [options.title, typeof options.message === 'string' ? options.message : ''].filter(Boolean).join('\n\n');
      if (alertOnly) { window.alert(text); resolve(true); } else resolve(window.confirm(text));
      return;
    }
    show({ ...options, id: nextId++, alertOnly, resolve });
  });
}

export const confirmDialog = (options: Options) => open(options, false);
export const alertDialog = (options: Omit<Options, 'cancelLabel'>) => open({ tone: 'info', confirmLabel: 'OK', ...options }, true).then(() => undefined);

const TONES: Record<DialogTone, { icon: LucideIcon; ring: string; iconBox: string; button: string }> = {
  danger: { icon: Trash2, ring: 'before:bg-red-500/70', iconBox: 'border-red-500/30 bg-red-500/10 text-red-300', button: 'bg-red-600 hover:bg-red-500 focus-visible:ring-red-400/40' },
  warning: { icon: AlertTriangle, ring: 'before:bg-amber-400/70', iconBox: 'border-amber-400/30 bg-amber-400/10 text-amber-300', button: 'bg-brand-500 hover:bg-brand-600 focus-visible:ring-brand-400/40' },
  info: { icon: Info, ring: 'before:bg-sky-400/70', iconBox: 'border-sky-400/30 bg-sky-400/10 text-sky-300', button: 'bg-brand-500 hover:bg-brand-600 focus-visible:ring-brand-400/40' }
};

export function ConfirmHost() {
  const [queue, setQueue] = useState<Request[]>([]);
  const current = queue[0] ?? null;
  const cancelRef = useRef<HTMLButtonElement>(null);
  const confirmRef = useRef<HTMLButtonElement>(null);
  const restoreFocus = useRef<HTMLElement | null>(null);

  useEffect(() => {
    show = (request) => setQueue((items) => [...items, request]);
    return () => { show = null; };
  }, []);

  const close = (ok: boolean) => {
    if (!current) return;
    current.resolve(ok);
    setQueue((items) => items.slice(1));
    restoreFocus.current?.focus?.();
  };

  useEffect(() => {
    if (!current) return;
    restoreFocus.current = document.activeElement as HTMLElement | null;
    // Destructive actions start on Cancel so a stray Enter does not delete anything.
    (current.tone === 'danger' && !current.alertOnly ? cancelRef.current : confirmRef.current)?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') { event.preventDefault(); close(false); }
      if (event.key === 'Tab') {
        // Keep focus inside the dialog.
        const buttons = [cancelRef.current, confirmRef.current].filter(Boolean) as HTMLElement[];
        const index = buttons.indexOf(document.activeElement as HTMLElement);
        event.preventDefault();
        buttons[(index + (event.shiftKey ? buttons.length - 1 : 1)) % buttons.length]?.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [current?.id]);

  if (!current) return null;
  const tone = TONES[current.tone ?? 'warning'];
  const Icon = tone.icon;

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center p-4">
      <div className="confirm-backdrop absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={() => close(false)} aria-hidden="true" />
      <div
        role={current.alertOnly ? 'alertdialog' : 'dialog'}
        aria-modal="true"
        aria-labelledby={`confirm-title-${current.id}`}
        aria-describedby={current.message ? `confirm-message-${current.id}` : undefined}
        className={`confirm-panel relative w-full max-w-md overflow-hidden rounded-xl border border-white/10 bg-surface shadow-2xl before:absolute before:inset-x-0 before:top-0 before:h-0.5 ${tone.ring}`}
      >
        <div className="flex gap-4 p-6">
          <span className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-full border ${tone.iconBox}`}><Icon className="h-5 w-5" /></span>
          <div className="min-w-0 pt-0.5">
            <h2 id={`confirm-title-${current.id}`} className="text-base font-semibold text-white">{current.title}</h2>
            {current.message ? <div id={`confirm-message-${current.id}`} className="mt-1.5 text-sm leading-relaxed text-slate-400">{current.message}</div> : null}
          </div>
        </div>
        <div className="flex justify-end gap-2 border-t border-white/5 bg-slate-950/40 px-6 py-3.5">
          {current.alertOnly ? null : (
            <button ref={cancelRef} type="button" onClick={() => close(false)} className="rounded-md border border-white/10 bg-white/[0.04] px-4 py-2 text-sm text-slate-200 outline-none hover:bg-white/[0.08] focus-visible:ring-2 focus-visible:ring-white/20">
              {current.cancelLabel ?? 'Cancel'}
            </button>
          )}
          <button ref={confirmRef} type="button" onClick={() => close(true)} className={`rounded-md px-4 py-2 text-sm font-medium text-white outline-none focus-visible:ring-2 ${tone.button}`}>
            {current.confirmLabel ?? 'Confirm'}
          </button>
        </div>
      </div>
    </div>
  );
}
