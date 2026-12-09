"use client";

import { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, HardDrive, Loader2, Trash2, X } from 'lucide-react';

// Deleting alert indices is the one thing on this page that destroys data, so the dialog shows
// exactly what goes, how much it frees, and asks for the word DELETE before it will run. The index
// Wazuh is writing to right now is listed but cannot be selected.

type IndexRow = { index: string; date: string | null; sizeBytes: number; docs: number; status: string; readOnly: boolean; current: boolean };
type Payload = { status: string; message?: string; items?: IndexRow[]; totalBytes?: number; writeIndex?: string | null };

function bytes(value: number | null | undefined) {
  if (value == null || !Number.isFinite(value)) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let size = value;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size >= 100 || unit === 0 ? Math.round(size) : size.toFixed(1)} ${units[unit]}`;
}

const BUTTON = 'rounded-md border border-white/10 bg-white/[0.04] px-2.5 py-1 text-xs text-slate-200 hover:bg-white/[0.08]';

export function FreeSpaceDialog({ targetBytes, onClose, onDone }: { targetBytes: number | null; onClose: () => void; onDone: (message: string) => void }) {
  const [data, setData] = useState<Payload | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [confirmText, setConfirmText] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    fetch('/api/management/indices', { cache: 'no-store' })
      .then((response) => response.json())
      .then((payload: Payload) => (payload.status === 'connected' ? setData(payload) : setError(payload.message ?? 'Could not list indices')))
      .catch((reason) => setError(reason instanceof Error ? reason.message : 'Could not list indices'));
  }, []);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !busy) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [busy, onClose]);

  const items = useMemo(() => data?.items ?? [], [data]);
  const deletable = useMemo(() => items.filter((row) => !row.current), [items]);
  const freed = useMemo(() => items.filter((row) => selected.has(row.index)).reduce((total, row) => total + row.sizeBytes, 0), [items, selected]);
  const docs = useMemo(() => items.filter((row) => selected.has(row.index)).reduce((total, row) => total + row.docs, 0), [items, selected]);
  const enough = targetBytes == null || freed >= targetBytes;

  const toggle = (name: string) =>
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });

  /** Oldest first until the space the indexer needs back is covered. */
  const selectUntilTarget = () => {
    const need = targetBytes ?? 0;
    const next = new Set<string>();
    let total = 0;
    for (const row of deletable) {
      if (total >= need) break;
      next.add(row.index);
      total += row.sizeBytes;
    }
    setSelected(next);
  };

  const selectOlderThan = (days: number) => {
    const cutoff = Date.now() - days * 86_400_000;
    setSelected(new Set(deletable.filter((row) => row.date && Date.parse(row.date) < cutoff).map((row) => row.index)));
  };

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const response = await fetch('/api/management/actions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'delete-indices', indices: [...selected] })
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok || payload?.status === 'error') throw new Error(payload?.message || `Request failed (${response.status})`);
      onDone(`${payload.title} — ${payload.detail}`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'The deletion failed');
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-[90] flex items-center justify-center p-4">
      <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={() => (busy ? undefined : onClose())} aria-hidden />
      <div role="dialog" aria-modal="true" aria-labelledby="free-space-title" className="relative flex max-h-[85vh] w-full max-w-3xl flex-col overflow-hidden rounded-xl border border-white/10 bg-surface shadow-2xl">
        <div className="flex items-start gap-3 border-b border-white/10 p-5">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full border border-amber-400/30 bg-amber-400/10 text-amber-300">
            <HardDrive className="h-5 w-5" />
          </span>
          <div className="min-w-0 flex-1">
            <h2 id="free-space-title" className="text-base font-semibold text-white">Free space on the indexer</h2>
            <p className="mt-1 text-sm text-slate-400">
              {targetBytes
                ? <>Delete the oldest alert indices until about <span className="font-medium text-amber-300">{bytes(targetBytes)}</span> is freed — that is what it takes for the node to drop below its high watermark, at which point the indexer lifts the write block itself.</>
                : 'Delete old alert indices to recover space. Nothing is archived first: the alerts in a deleted index are gone.'}
            </p>
          </div>
          <button type="button" onClick={onClose} disabled={busy} className="shrink-0 rounded-md p-1 text-slate-400 hover:bg-white/[0.06] hover:text-white disabled:opacity-40" aria-label="Close">
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 border-b border-white/10 px-5 py-3">
          {targetBytes ? <button type="button" onClick={selectUntilTarget} className={BUTTON}>Select oldest until {bytes(targetBytes)} freed</button> : null}
          <button type="button" onClick={() => selectOlderThan(90)} className={BUTTON}>Older than 90 days</button>
          <button type="button" onClick={() => selectOlderThan(180)} className={BUTTON}>Older than 180 days</button>
          <button type="button" onClick={() => setSelected(new Set())} className={BUTTON}>Clear selection</button>
          <span className="ml-auto text-xs text-slate-500">{items.length} index(es) · {bytes(data?.totalBytes)} total</span>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-2">
          {error && !items.length ? <div className="py-6 text-sm text-red-300">{error}</div> : null}
          {!data && !error ? <div className="py-6 text-sm text-slate-400">Loading the index list…</div> : null}
          <table className="w-full text-sm">
            <tbody>
              {items.map((row) => {
                const checked = selected.has(row.index);
                return (
                  <tr key={row.index} className={`border-b border-white/5 last:border-0 ${row.current ? 'opacity-50' : ''}`}>
                    <td className="py-1.5 pr-3">
                      <label className="flex cursor-pointer items-center gap-2.5">
                        <input type="checkbox" checked={checked} disabled={row.current || busy} onChange={() => toggle(row.index)} className="h-4 w-4 shrink-0 accent-red-500" />
                        <span className="truncate font-mono text-xs text-slate-300">{row.index}</span>
                        {row.current ? <span className="shrink-0 rounded bg-sky-500/20 px-1 text-[10px] uppercase text-sky-200">writing now</span> : null}
                        {row.readOnly ? <span className="shrink-0 rounded bg-red-500/20 px-1 text-[10px] uppercase text-red-200">read-only</span> : null}
                      </label>
                    </td>
                    <td className="whitespace-nowrap py-1.5 pr-3 text-right text-xs text-slate-500">{row.docs.toLocaleString()} docs</td>
                    <td className="whitespace-nowrap py-1.5 text-right text-xs text-slate-300">{bytes(row.sizeBytes)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <div className="border-t border-white/10 bg-slate-950/40 px-5 py-4">
          {error && items.length ? <div className="mb-3 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">{error}</div> : null}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-sm">
              <span className="font-medium text-white">{selected.size} index(es) selected</span>
              <span className="text-slate-400"> · frees {bytes(freed)} · removes {docs.toLocaleString()} alerts</span>
              {targetBytes && selected.size > 0 && !enough ? (
                <div className="mt-1 flex items-center gap-1.5 text-xs text-amber-300">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  {bytes(targetBytes - freed)} short of what the block needs — select a few more.
                </div>
              ) : null}
            </div>
            <div className="flex items-center gap-2">
              <input
                value={confirmText}
                onChange={(event) => setConfirmText(event.target.value)}
                placeholder="Type DELETE"
                aria-label="Type DELETE to confirm"
                disabled={busy || selected.size === 0}
                className="w-32 rounded-md border border-white/10 bg-slate-950/70 px-3 py-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-red-500/40 disabled:opacity-40"
              />
              <button type="button" onClick={onClose} disabled={busy} className="rounded-md border border-white/10 bg-white/[0.04] px-4 py-2 text-sm text-slate-200 hover:bg-white/[0.08] disabled:opacity-40">
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void run()}
                disabled={busy || selected.size === 0 || confirmText.trim().toUpperCase() !== 'DELETE'}
                className="inline-flex items-center gap-2 rounded-md bg-red-600 px-4 py-2 text-sm font-medium text-white hover:bg-red-500 disabled:opacity-40"
              >
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Trash2 className="h-4 w-4" />}
                Delete {selected.size || ''} index(es)
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
