"use client";

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { AlertTriangle, CalendarCheck, FileText, FolderArchive } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { useApi } from '@/components/soc/use-api';
import type { DailyArchive } from '@/lib/wazuh/platform-settings';
import { EmailSettingsCard } from './email-settings';
import { DiscordScheduleCard } from './schedule-card';
import { SettingsCard, cardSelect } from './settings-ui';
import { HelpTip } from '@/components/soc/help-tip';
import { SaveButton, useDirty } from '@/components/soc/save-button';

// Everything that runs on its own or is filled in for you: the daily report, who reports are
// emailed to, and the Discord summary. The Reports pages themselves only build and read reports.

type Payload = { status: string; message?: string; dailyArchive: DailyArchive; timezone: string };

const RETENTION = [30, 90, 180, 365];
const HOURS = Array.from({ length: 24 }, (_, hour) => hour);
const hourLabel = (hour: number) => `${String(hour).padStart(2, '0')}:00`;
// Office hours start here when the choice is first made; both the same hour means the whole day.
const OFFICE = { start: 9, end: 18 };

function DailyReportCard() {
  const [tick, setTick] = useState(0);
  const { data, error } = useApi<Payload>('/api/reports/archive/settings', tick);
  const [form, setForm] = useState<DailyArchive>({ enabled: true, retentionDays: 90, dayStart: 0, dayEnd: 0 });
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);
  const timezone = data?.timezone ?? 'Asia/Dhaka';

  useEffect(() => { if (data?.dailyArchive) setForm(data.dailyArchive); }, [data?.dailyArchive]);

  const wholeDay = form.dayStart === form.dayEnd;
  const dirty = useDirty(form, data?.dailyArchive);

  const save = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const response = await fetch('/api/reports/archive/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(form) });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      setTick((value) => value + 1);
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Could not save' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <SettingsCard
      icon={CalendarCheck}
      title="Automatic daily report"
      help={`One report a day, written to the archive just after the period below ends (${timezone}). Missed days are filled in when the server comes back.`}
      state={form.enabled ? { tone: 'on', label: wholeDay ? 'On · whole day' : `On · ${hourLabel(form.dayStart)}–${hourLabel(form.dayEnd)}` } : { tone: 'off', label: 'Off' }}
    >
      {error ? <div className="text-sm text-red-300">{error}</div> : null}

      <label className="flex cursor-pointer items-start gap-2.5 rounded-md border border-white/10 bg-white/[0.02] px-3 py-2.5 text-sm text-slate-300 hover:bg-white/[0.04]">
        <input type="checkbox" checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} className="mt-0.5 h-4 w-4 accent-[#f16825]" />
        <span className="inline-flex items-center gap-1.5">Write a report every day<HelpTip text="Off means no daily report is created. Reports you save by hand are not affected." /></span>
      </label>

      <div className="space-y-3 rounded-md border border-white/10 bg-white/[0.02] px-3 py-3">
        <label className="block text-sm text-slate-400">
          <span className="flex items-center gap-1.5">
            Each report covers
            <HelpTip text="The report is written just after the period ends — after midnight for a whole day, or at the end of your office hours." />
          </span>
          <select
            value={wholeDay ? 'day' : 'office'}
            onChange={(event) => setForm({ ...form, ...(event.target.value === 'day' ? { dayStart: 0, dayEnd: 0 } : { dayStart: OFFICE.start, dayEnd: OFFICE.end }) })}
            className={cardSelect}
          >
            <option value="day">The whole day — midnight to midnight</option>
            <option value="office">Office hours only</option>
          </select>
        </label>

        {wholeDay ? null : (
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="block text-sm text-slate-400">
              From
              <select value={form.dayStart} onChange={(event) => setForm({ ...form, dayStart: Number(event.target.value) })} className={cardSelect}>
                {HOURS.map((hour) => <option key={hour} value={hour}>{hourLabel(hour)}</option>)}
              </select>
            </label>
            <label className="block text-sm text-slate-400">
              To
              <select value={form.dayEnd} onChange={(event) => setForm({ ...form, dayEnd: Number(event.target.value) })} className={cardSelect}>
                {HOURS.map((hour) => <option key={hour} value={hour}>{hourLabel(hour)}</option>)}
              </select>
            </label>
          </div>
        )}

        <p className="text-xs text-slate-500">
          {wholeDay
            ? `Written just after midnight (${timezone}).`
            : `Written just after ${hourLabel(form.dayEnd)} (${timezone}), so it is ready the same evening.`}
        </p>
        {wholeDay ? null : (
          <p className="flex items-start gap-2 text-xs text-amber-200/80">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
            Alerts outside these hours are not in this report.
          </p>
        )}
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <label className="block text-sm text-slate-400">
          <span className="flex items-center gap-1.5">
            Keep daily reports for
            <HelpTip text="Older ones are deleted automatically. Reports you saved yourself and escalations are kept." />
          </span>
          <select value={form.retentionDays} onChange={(event) => setForm({ ...form, retentionDays: Number(event.target.value) })} className={cardSelect}>
            {RETENTION.map((days) => <option key={days} value={days}>{days} days</option>)}
          </select>
        </label>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <SaveButton dirty={dirty} busy={busy} onClick={() => void save()} />
        {message?.tone === 'error' ? <span className="text-sm text-red-300">{message.text}</span> : null}
      </div>
    </SettingsCard>
  );
}

const link = 'inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.04] px-3 py-1.5 text-sm text-slate-200 hover:bg-white/[0.08]';

export function ReportSettingsPage() {
  return (
    <PageFrame
      eyebrow="Reporting"
      title="Report Settings"
      help="Set up once. Nothing here changes a report you have already saved."
      actions={
        <div className="flex flex-wrap gap-2">
          <Link href="/reports" className={link}><FileText className="h-4 w-4" />Build a report</Link>
          <Link href="/reports/archive" className={link}><FolderArchive className="h-4 w-4" />Report Archive</Link>
        </div>
      }
    >
      <DailyReportCard />
      <EmailSettingsCard />
      <DiscordScheduleCard />
    </PageFrame>
  );
}
