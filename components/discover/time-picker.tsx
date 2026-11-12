"use client";

import { useEffect, useRef, useState } from 'react';
import { CalendarDays, ChevronDown, Pause, Play, RefreshCw } from 'lucide-react';
import {
  COMMONLY_USED,
  UNIT_LABELS,
  describeRange,
  formatAbsolute,
  isValidDateExpression,
  resolveDate,
  type TimeBounds,
  type TimeUnit
} from '@/lib/discover/date-math';

const RECENT_KEY = 'paynext-recent-time-ranges';
const UNITS: TimeUnit[] = ['s', 'm', 'h', 'd', 'w', 'M', 'y'];
const REFRESH_UNITS = [{ value: 1, label: 'seconds' }, { value: 60, label: 'minutes' }, { value: 3600, label: 'hours' }];

export type RefreshSetting = { seconds: number; paused: boolean };

function readRecent(): TimeBounds[] {
  try {
    const parsed = JSON.parse(window.localStorage.getItem(RECENT_KEY) ?? '[]');
    return Array.isArray(parsed) ? parsed.filter((item) => isValidDateExpression(item?.from) && isValidDateExpression(item?.to)).slice(0, 8) : [];
  } catch {
    return [];
  }
}

function rememberRecent(bounds: TimeBounds) {
  try {
    const next = [bounds, ...readRecent().filter((item) => item.from !== bounds.from || item.to !== bounds.to)].slice(0, 8);
    window.localStorage.setItem(RECENT_KEY, JSON.stringify(next));
  } catch {
    // Recently used is a convenience only.
  }
}

function usePopover() {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onClick = (event: MouseEvent) => { if (!ref.current?.contains(event.target as Node)) setOpen(false); };
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') setOpen(false); };
    window.addEventListener('mousedown', onClick);
    window.addEventListener('keydown', onKey);
    return () => { window.removeEventListener('mousedown', onClick); window.removeEventListener('keydown', onKey); };
  }, [open]);
  return { open, setOpen, ref };
}

const FIELD = 'rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-white outline-none focus:border-brand-500/50';
const LINK = 'text-left text-sm text-brand-300 hover:underline';

function toLocalInput(date: Date) {
  const offset = date.getTimezoneOffset() * 60_000;
  return new Date(date.getTime() - offset).toISOString().slice(0, 19);
}

// Edits one end of the range: absolute date, relative ("N units ago") or now.
function EndpointEditor({ label, value, roundUp, onChange }: { label: string; value: string; roundUp: boolean; onChange: (value: string) => void }) {
  const { open, setOpen, ref } = usePopover();
  const resolved = resolveDate(value, roundUp);
  const [tab, setTab] = useState<'absolute' | 'relative' | 'now'>('absolute');
  const [absolute, setAbsolute] = useState('');
  const [amount, setAmount] = useState('15');
  const [unit, setUnit] = useState<TimeUnit>('m');

  useEffect(() => {
    if (!open) return;
    setAbsolute(toLocalInput(resolved ?? new Date()));
    const match = value.match(/^now-(\d+)([smhdwMy])$/);
    setTab(value === 'now' ? 'now' : match ? 'relative' : 'absolute');
    if (match) { setAmount(match[1]); setUnit(match[2] as TimeUnit); }
  }, [open]);

  return (
    <div ref={ref} className="relative min-w-0">
      <button type="button" onClick={() => setOpen((current) => !current)} className="max-w-full truncate rounded-md px-2 py-1 text-sm text-slate-200 hover:bg-white/[0.06]" title={label}>
        {value === 'now' ? 'now' : resolved ? formatAbsolute(resolved) : value}
      </button>
      {open ? (
        <div className="absolute right-0 top-full z-40 mt-2 w-[min(320px,calc(100vw-2rem))] rounded-md border border-white/10 bg-surface p-4 shadow-panel">
          <div className="mb-3 flex gap-1 rounded-md bg-white/[0.04] p-1 text-sm">
            {(['absolute', 'relative', 'now'] as const).map((item) => (
              <button key={item} type="button" onClick={() => setTab(item)} className={`flex-1 rounded-md px-2 py-1.5 capitalize ${tab === item ? 'bg-brand-500/15 text-brand-200' : 'text-slate-400 hover:text-white'}`}>{item}</button>
            ))}
          </div>
          {tab === 'absolute' ? (
            <div className="space-y-3">
              <input type="datetime-local" step="1" value={absolute} onChange={(event) => setAbsolute(event.target.value)} className={`${FIELD} w-full`} />
              <button type="button" disabled={!Number.isFinite(Date.parse(absolute))} onClick={() => { onChange(new Date(absolute).toISOString()); setOpen(false); }} className="w-full rounded-md bg-brand-500 px-3 py-2 text-sm font-medium text-[#ffffff] hover:bg-brand-600 disabled:opacity-40">Set {label.toLowerCase()}</button>
            </div>
          ) : tab === 'relative' ? (
            <div className="space-y-3">
              <div className="flex gap-2">
                <input type="number" min={1} value={amount} onChange={(event) => setAmount(event.target.value)} className={`${FIELD} w-24`} />
                <select value={unit} onChange={(event) => setUnit(event.target.value as TimeUnit)} className={`${FIELD} flex-1`}>
                  {UNITS.map((item) => <option key={item} value={item}>{UNIT_LABELS[item].plural} ago</option>)}
                </select>
              </div>
              <button type="button" disabled={!(Number(amount) > 0)} onClick={() => { onChange(`now-${Math.floor(Number(amount))}${unit}`); setOpen(false); }} className="w-full rounded-md bg-brand-500 px-3 py-2 text-sm font-medium text-[#ffffff] hover:bg-brand-600 disabled:opacity-40">Set {label.toLowerCase()}</button>
            </div>
          ) : (
            <div className="space-y-3">
              <p className="text-sm text-slate-400">Setting the time to &quot;now&quot; means that on every refresh this time will be set to the time of the refresh.</p>
              <button type="button" onClick={() => { onChange('now'); setOpen(false); }} className="w-full rounded-md bg-brand-500 px-3 py-2 text-sm font-medium text-[#ffffff] hover:bg-brand-600">Set {label.toLowerCase()} to now</button>
            </div>
          )}
        </div>
      ) : null}
    </div>
  );
}

export function TimePicker({ value, onChange, onRefresh, refreshing, refresh, onRefreshChange, dirty, onApplyQuery }: {
  value: TimeBounds;
  onChange: (bounds: TimeBounds) => void;
  onRefresh: () => void;
  refreshing?: boolean;
  refresh: RefreshSetting;
  onRefreshChange: (setting: RefreshSetting) => void;
  /** True when the search box has unsubmitted text; the button then reads "Update". */
  dirty?: boolean;
  onApplyQuery?: () => void;
}) {
  const { open, setOpen, ref } = usePopover();
  const [showDates, setShowDates] = useState(false);
  const [direction, setDirection] = useState<'last' | 'next'>('last');
  const [amount, setAmount] = useState('24');
  const [unit, setUnit] = useState<TimeUnit>('h');
  const [recent, setRecent] = useState<TimeBounds[]>([]);
  const [refreshAmount, setRefreshAmount] = useState('0');
  const [refreshUnit, setRefreshUnit] = useState(1);

  useEffect(() => { if (open) setRecent(readRecent()); }, [open]);
  useEffect(() => {
    const unitValue = [...REFRESH_UNITS].reverse().find((item) => refresh.seconds > 0 && refresh.seconds % item.value === 0)?.value ?? 1;
    setRefreshUnit(unitValue);
    setRefreshAmount(String(refresh.seconds / unitValue));
  }, [refresh.seconds]);

  const apply = (bounds: TimeBounds) => {
    rememberRecent(bounds);
    onChange(bounds);
    setOpen(false);
  };

  const quickApply = () => {
    const count = Math.floor(Number(amount));
    if (!(count > 0)) return;
    apply(direction === 'last' ? { from: `now-${count}${unit}`, to: 'now' } : { from: 'now', to: `now+${count}${unit}` });
  };

  const refreshSeconds = Math.floor(Number(refreshAmount) * refreshUnit);
  const autoRefreshing = refresh.seconds > 0 && !refresh.paused;

  return (
    <div className="flex min-w-0 flex-1 gap-2 sm:flex-none">
      <div ref={ref} className="relative flex min-w-0 flex-1 items-center rounded-md border border-white/10 bg-white/[0.03]">
        <button
          type="button"
          onClick={() => setOpen((current) => !current)}
          aria-expanded={open}
          aria-label="Quick select time range"
          className="flex items-center gap-1 self-stretch rounded-l-2xl border-r border-white/10 px-3 text-brand-300 hover:bg-white/[0.04]"
        >
          <CalendarDays className="h-4 w-4" />
          <ChevronDown className="h-3 w-3" />
        </button>

        {showDates ? (
          <div className="flex min-w-0 flex-1 items-center gap-1 px-1">
            <EndpointEditor label="Start date" value={value.from} roundUp={false} onChange={(from) => apply({ from, to: value.to })} />
            <span className="text-slate-500">→</span>
            <EndpointEditor label="End date" value={value.to} roundUp onChange={(to) => apply({ from: value.from, to })} />
          </div>
        ) : (
          <button type="button" onClick={() => setOpen(true)} className="min-w-0 flex-1 truncate px-3 py-2.5 text-left text-sm text-white" suppressHydrationWarning>
            {describeRange(value)}
          </button>
        )}

        <button type="button" onClick={() => setShowDates((current) => !current)} className="hidden shrink-0 px-3 text-sm text-brand-300 hover:underline sm:block">
          {showDates ? 'Hide dates' : 'Show dates'}
        </button>

        {open ? (
          <div className="absolute left-0 top-full z-40 mt-2 w-[min(440px,calc(100vw-2rem))] divide-y sm:left-auto sm:right-0 divide-white/10 rounded-md border border-white/10 bg-surface shadow-panel">
            <section className="p-4">
              <h4 className="mb-2 text-sm font-semibold text-white">Quick select</h4>
              <div className="flex gap-2">
                <select value={direction} onChange={(event) => setDirection(event.target.value as 'last' | 'next')} className={`${FIELD} w-20 sm:w-24`}>
                  <option value="last">Last</option>
                  <option value="next">Next</option>
                </select>
                <input type="number" min={1} value={amount} onChange={(event) => setAmount(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter') quickApply(); }} className={`${FIELD} w-16 sm:w-20`} aria-label="Amount" />
                <select value={unit} onChange={(event) => setUnit(event.target.value as TimeUnit)} className={`${FIELD} min-w-0 flex-1`}>
                  {UNITS.map((item) => <option key={item} value={item}>{UNIT_LABELS[item].plural}</option>)}
                </select>
                <button type="button" onClick={quickApply} className="rounded-md border border-brand-500/40 px-3 text-sm font-medium text-brand-300 hover:bg-brand-500/10">Apply</button>
              </div>
            </section>

            <section className="p-4">
              <h4 className="mb-2 text-sm font-semibold text-white">Commonly used</h4>
              <div className="grid grid-cols-2 gap-x-4 gap-y-1.5">
                {COMMONLY_USED.map((item) => <button key={item.label} type="button" onClick={() => apply(item)} className={LINK}>{item.label}</button>)}
              </div>
            </section>

            {recent.length ? (
              <section className="p-4">
                <h4 className="mb-2 text-sm font-semibold text-white">Recently used date ranges</h4>
                <div className="max-h-32 space-y-1.5 overflow-auto">
                  {recent.map((item) => <button key={`${item.from}|${item.to}`} type="button" onClick={() => apply(item)} className={`${LINK} block`}>{describeRange(item)}</button>)}
                </div>
              </section>
            ) : null}

            <section className="p-4">
              <h4 className="mb-2 text-sm font-semibold text-white">Refresh every</h4>
              <div className="flex gap-2">
                <input type="number" min={0} value={refreshAmount} onChange={(event) => setRefreshAmount(event.target.value)} className={`${FIELD} w-24`} aria-label="Refresh interval" />
                <select value={refreshUnit} onChange={(event) => setRefreshUnit(Number(event.target.value))} className={`${FIELD} min-w-0 flex-1`}>
                  {REFRESH_UNITS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
                </select>
                {autoRefreshing ? (
                  <button type="button" onClick={() => onRefreshChange({ ...refresh, paused: true })} className="inline-flex items-center gap-1.5 rounded-md border border-white/10 px-3 text-sm text-slate-200 hover:bg-white/[0.05]">
                    <Pause className="h-3.5 w-3.5" /> Stop
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={!(refreshSeconds >= 5)}
                    onClick={() => onRefreshChange({ seconds: refreshSeconds, paused: false })}
                    className="inline-flex items-center gap-1.5 rounded-md border border-white/10 px-3 text-sm text-slate-200 hover:bg-white/[0.05] disabled:opacity-40"
                    title="Minimum 5 seconds"
                  >
                    <Play className="h-3.5 w-3.5" /> Start
                  </button>
                )}
              </div>
            </section>
          </div>
        ) : null}
      </div>

      <button
        type="button"
        onClick={() => (dirty && onApplyQuery ? onApplyQuery() : onRefresh())}
        className="inline-flex shrink-0 items-center gap-2 rounded-md border border-brand-500/40 bg-brand-500/10 px-4 py-2.5 text-sm font-medium text-brand-200 hover:bg-brand-500/20"
      >
        <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
        {dirty ? 'Update' : 'Refresh'}
        {autoRefreshing ? <span className="rounded-md bg-brand-500/20 px-1.5 text-sm">{refresh.seconds}s</span> : null}
      </button>
    </div>
  );
}
