import { AlertTriangle, X } from 'lucide-react';
import { IpIntelligence } from './geo';
import { readLog, summarizeAlert } from '@/lib/wazuh/log-readout';

/**
 * The raw line, wherever this page's event shape keeps it. Every caller passes a different object
 * — an indexer _source, an incident's stored copy, a malware row — so the drawer looks for the log
 * rather than making nine pages agree on a prop.
 */
function pickLog(event: unknown): string | null {
  if (typeof event === 'string') return event.length > 20 ? event : null;
  if (!event || typeof event !== 'object') return null;
  const source = event as Record<string, unknown>;
  const data = (source.data && typeof source.data === 'object' ? source.data : {}) as Record<string, unknown>;
  for (const value of [source.full_log, data.full_log, source.message, data.message, source.log, data.log]) {
    if (typeof value === 'string' && value.length > 20) return value;
  }
  return null;
}

export function EventDetailDrawer({
  open,
  title,
  fields,
  rawEvent,
  fullLog,
  onClose
}: {
  open: boolean;
  title: string;
  fields: Array<{ label: string; value: string }>;
  rawEvent: unknown;
  /** The raw line the device wrote. Left out, it is taken from the event itself. */
  fullLog?: string | null;
  onClose: () => void;
}) {
  if (!open) {
    return null;
  }

  // A rule name says a rule matched. It does not say what the request was, or whether the device
  // stopped it — and on a product whose decoder extracted no fields, the rule name is all there is
  // until someone reads four thousand characters of quoted CSV.
  const log = pickLog(fullLog) ?? pickLog(rawEvent);
  const readout = readLog(log);
  // The same alert as a few sentences. The fields below say what is in it; this says what
  // happened, which is the question someone opening a drawer actually has.
  const story = summarizeAlert(rawEvent);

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
            {story ? (
              <div className="min-w-0 rounded-md border border-brand-500/25 bg-brand-500/[0.06] px-4 py-3">
                <div className="text-sm text-brand-300">In plain words</div>
                <p className="mt-1 break-words text-sm leading-6 text-slate-200">{story}</p>
              </div>
            ) : null}
            {fields.map((field) => (
              <div key={field.label} className="min-w-0 rounded-md border border-white/10 bg-white/[0.03] px-4 py-3">
                <div className="text-sm text-slate-500">{field.label}</div>
                <div className="mt-1 whitespace-pre-wrap break-words text-sm text-slate-200">{field.value}</div>
              </div>
            ))}
            <IpIntelligence rawEvent={rawEvent} />
          </div>
          <div className="min-w-0 space-y-4">
            {readout.length ? (
              <div className="rounded-md border border-white/10 bg-white/[0.03] p-4">
                <div className="text-sm text-brand-300">What the log says</div>
                <dl className="mt-3 space-y-2">
                  {readout.map((row) => (
                    <div key={row.label} className="min-w-0">
                      <dt className="text-xs text-slate-500">{row.label}</dt>
                      <dd className={`mt-0.5 flex min-w-0 items-start gap-1.5 whitespace-pre-wrap break-words font-mono text-sm ${row.tone === 'alarm' ? 'text-amber-200' : 'text-slate-200'}`}>
                        {row.tone === 'alarm' ? <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" /> : null}
                        <span className="min-w-0">{row.value}</span>
                      </dd>
                    </div>
                  ))}
                </dl>
                <div className="mt-3 text-xs text-slate-600">Read from the raw line below, not from decoded fields — check it against the log before acting on it.</div>
              </div>
            ) : null}

            {log ? (
              <details className="rounded-md border border-white/10 bg-slate-950/60 p-4" open={!readout.length}>
                <summary className="cursor-pointer text-sm text-brand-300 marker:text-slate-600">Raw log line</summary>
                <pre className="mt-3 max-h-80 overflow-auto whitespace-pre-wrap break-words font-mono text-xs leading-5 text-slate-300">{log}</pre>
              </details>
            ) : null}

            <details className="rounded-md border border-white/10 bg-slate-950/60 p-4" open={!log}>
              <summary className="cursor-pointer text-sm text-brand-300 marker:text-slate-600">Raw Wazuh event</summary>
              <pre className="mt-3 max-h-80 overflow-auto whitespace-pre-wrap break-words text-sm leading-5 text-slate-200">{JSON.stringify(rawEvent, null, 2)}</pre>
            </details>
          </div>
        </div>
      </div>
    </div>
  );
}
