"use client";

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { AlertTriangle, CalendarClock, CheckCircle2, Loader2, Save, Send, XCircle } from 'lucide-react';
import { useApi } from '@/components/soc/use-api';
import type { ReportRun, ReportSchedule } from '@/lib/wazuh/platform-settings';
import { SettingsCard, cardSelect, saveButton, secondaryButton } from './settings-ui';
import { useTimezoneFormat } from './reports-page';

// "Scheduled summary to Discord" — lives on Report Settings. The Reports page only builds reports.

type SchedulePayload = { status: string; message?: string; schedule: ReportSchedule; timezone: string; nextSend: string | null; runs: ReportRun[]; discordConfigured: boolean };

const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const DAY_MS = 24 * 60 * 60 * 1000;

const periodNow = (frequency: ReportSchedule['frequency']) => {
  const end = Date.now();
  return { start: new Date(end - (frequency === 'weekly' ? 7 * DAY_MS : DAY_MS)).toISOString(), end: new Date(end).toISOString() };
};

export function DiscordScheduleCard() {
  const [tick, setTick] = useState(0);
  const { data, error } = useApi<SchedulePayload>('/api/reports/schedule', tick);
  const [form, setForm] = useState<ReportSchedule>({ enabled: false, frequency: 'daily', hour: 9, weekday: 0 });
  const [busy, setBusy] = useState<'save' | 'send' | null>(null);
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);
  const when = useTimezoneFormat(data?.timezone ?? 'Asia/Dhaka');

  useEffect(() => { if (data?.schedule) setForm(data.schedule); }, [data?.schedule]);

  const call = async (kind: 'save' | 'send') => {
    setBusy(kind);
    setMessage(null);
    try {
      const response = await fetch(kind === 'save' ? '/api/reports/schedule' : '/api/reports/send', {
        method: kind === 'save' ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        // "Post one now" uses the schedule's own window: the last 24 hours, or the last 7 days.
        body: JSON.stringify(kind === 'save' ? form : periodNow(form.frequency))
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      setMessage({ tone: 'ok', text: kind === 'save' ? (form.enabled ? 'Schedule saved.' : 'Schedule turned off.') : 'Summary posted to Discord.' });
      setTick((value) => value + 1);
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Request failed' });
    } finally {
      setBusy(null);
    }
  };

  return (
    <SettingsCard
      icon={CalendarClock}
      title="Scheduled summary to Discord"
      description="Posts the headline numbers and findings of the last day or week to the Discord channel set up on the Notifications page. This is a short chat summary — not the PDF report."
      state={form.enabled ? { tone: 'on', label: 'On' } : { tone: 'off', label: 'Off' }}
    >
      {error ? <div className="text-sm text-red-300">{error}</div> : null}
      {data && !data.discordConfigured ? (
        <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/[0.07] px-3 py-2 text-sm text-amber-100">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <span>No Discord webhook yet. Add one on the <Link href="/notifications" className="underline">Notifications</Link> page first.</span>
        </div>
      ) : null}

      <label className="flex cursor-pointer items-start gap-2.5 rounded-md border border-white/10 bg-white/[0.02] px-3 py-2.5 text-sm text-slate-300 hover:bg-white/[0.04]">
        <input type="checkbox" checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} className="mt-0.5 h-4 w-4 accent-[#f16825]" />
        <span>Post a summary automatically<span className="block text-xs text-slate-500">Turn this off to keep the schedule but stop posting.</span></span>
      </label>

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        <label className="block text-sm text-slate-400">
          How often
          <select value={form.frequency} onChange={(event) => setForm({ ...form, frequency: event.target.value as ReportSchedule['frequency'] })} className={cardSelect}>
            <option value="daily">Every day (last 24 hours)</option>
            <option value="weekly">Every week (last 7 days)</option>
          </select>
        </label>
        {form.frequency === 'weekly' ? (
          <label className="block text-sm text-slate-400">
            Day
            <select value={form.weekday} onChange={(event) => setForm({ ...form, weekday: Number(event.target.value) })} className={cardSelect}>
              {WEEKDAYS.map((day, index) => <option key={day} value={index}>{day}</option>)}
            </select>
          </label>
        ) : null}
        <label className="block text-sm text-slate-400">
          Time ({data?.timezone ?? '…'})
          <select value={form.hour} onChange={(event) => setForm({ ...form, hour: Number(event.target.value) })} className={cardSelect}>
            {Array.from({ length: 24 }, (_, hour) => <option key={hour} value={hour}>{`${String(hour).padStart(2, '0')}:00`}</option>)}
          </select>
        </label>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <button type="button" onClick={() => void call('save')} disabled={busy !== null} className={saveButton}>
          {busy === 'save' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}Save
        </button>
        <button type="button" onClick={() => void call('send')} disabled={busy !== null || !data?.discordConfigured} title={data?.discordConfigured ? (form.frequency === 'weekly' ? 'Posts a summary of the last 7 days right now' : 'Posts a summary of the last 24 hours right now') : 'Set up a Discord webhook first'} className={secondaryButton}>
          {busy === 'send' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}Post one now
        </button>
        {data?.nextSend && form.enabled ? <span className="text-sm text-slate-500">Next: {when(data.nextSend)}</span> : null}
        {message ? <span className={`text-sm ${message.tone === 'ok' ? 'text-emerald-300' : 'text-red-300'}`}>{message.text}</span> : null}
      </div>

      {data?.runs.length ? (
        <details className="rounded-md border border-white/10 bg-white/[0.02]">
          <summary className="cursor-pointer px-3 py-2 text-sm text-slate-300 hover:text-white">Recent posts ({data.runs.length})</summary>
          <ul className="space-y-1.5 border-t border-white/10 px-3 py-2.5 text-sm">
            {data.runs.slice(0, 6).map((run) => (
              <li key={`${run.at}-${run.period}`} className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
                {run.ok ? <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-label="Sent" /> : <XCircle className="h-4 w-4 text-red-400" aria-label="Failed" />}
                <span className="text-slate-300">{when(run.at)}</span>
                <span className="text-slate-500">{run.kind === 'scheduled' ? 'Scheduled' : 'Manual'} · {run.period}</span>
                {run.error ? <span className="text-red-300">{run.error}</span> : null}
              </li>
            ))}
          </ul>
        </details>
      ) : null}
    </SettingsCard>
  );
}
