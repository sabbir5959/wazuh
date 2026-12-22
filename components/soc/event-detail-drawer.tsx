import { X } from 'lucide-react';
import { IpIntelligence } from './geo';

export function EventDetailDrawer({
  open,
  title,
  fields,
  rawEvent,
  onClose
}: {
  open: boolean;
  title: string;
  fields: Array<{ label: string; value: string }>;
  rawEvent: unknown;
  onClose: () => void;
}) {
  if (!open) {
    return null;
  }

  return (
    <div className="fixed inset-0 z-50 flex items-end justify-end bg-black/60 p-3 backdrop-blur-sm lg:p-6">
      <div className="flex h-full w-full max-w-[880px] flex-col overflow-hidden rounded-lg border border-white/10 bg-surface shadow-panel">
        <div className="flex items-start justify-between gap-4 border-b border-white/10 p-5">
          <div className="min-w-0">
            <div className="text-sm text-brand-300">Event detail</div>
            <h3 className="mt-1 break-words text-base font-semibold text-white">{title}</h3>
          </div>
          <button type="button" onClick={onClose} className="rounded-md border border-white/10 bg-white/[0.03] p-2 text-slate-200 hover:bg-white/[0.06]" aria-label="Close event drawer">
            <X className="h-5 w-5" />
          </button>
        </div>
        {/* Both columns are min-w-0: a grid track is as wide as its content by default, so one long
            unbroken value (a firewall full_log is thousands of characters with no spaces) would push
            the column over its neighbour instead of wrapping inside it. */}
        <div className="grid min-h-0 flex-1 gap-4 overflow-auto p-5 lg:grid-cols-[0.9fr_1.1fr]">
          <div className="min-w-0 space-y-3">
            {fields.map((field) => (
              <div key={field.label} className="min-w-0 rounded-md border border-white/10 bg-white/[0.03] px-4 py-3">
                <div className="text-sm text-slate-500">{field.label}</div>
                <div className="mt-1 whitespace-pre-wrap break-words text-sm text-slate-200">{field.value}</div>
              </div>
            ))}
            <IpIntelligence rawEvent={rawEvent} />
          </div>
          <div className="min-w-0 rounded-md border border-white/10 bg-slate-950/60 p-4">
            <div className="text-sm text-brand-300">Raw Wazuh event</div>
            <pre className="mt-3 max-h-[calc(100vh-12rem)] overflow-auto whitespace-pre-wrap break-words text-sm leading-5 text-slate-200">{JSON.stringify(rawEvent, null, 2)}</pre>
          </div>
        </div>
      </div>
    </div>
  );
}
