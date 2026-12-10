"use client";

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { CalendarCheck, FileText, FolderArchive, Loader2, Save } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { useApi } from '@/components/soc/use-api';
import type { DailyArchive } from '@/lib/wazuh/platform-settings';
import { EmailSettingsCard } from './email-settings';
import { DiscordScheduleCard } from './schedule-card';
import { SettingsCard, cardSelect, saveButton } from './settings-ui';

// Everything that runs on its own or is filled in for you: the daily report, who reports are
// emailed to, and the Discord summary. The Reports pages themselves only build and read reports.

type Payload = { status: string; message?: string; dailyArchive: DailyArchive; timezone: string };

const RETENTION = [30, 90, 180, 365];

function DailyReportCard() {
  const [tick, setTick] = useState(0);
  const { data, error } = useApi<Payload>('/api/reports/archive/settings', tick);
  const [form, setForm] = useState<DailyArchive>({ enabled: true, retentionDays: 90 });
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);
  const timezone = data?.timezone ?? 'Asia/Dhaka';

  useEffect(() => { if (data?.dailyArchive) setForm(data.dailyArchive); }, [data?.dailyArchive]);

  const save = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const response = await fetch('/api/reports/archive/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(form) });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      setMessage({ tone: 'ok', text: 'Saved.' });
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
      description={`Just after midnight (${timezone}) the full SOC report for the previous day is written to the archive, ready to download. If the server was off, up to 3 missed days are filled in when it starts again.`}
      state={form.enabled ? { tone: 'on', label: 'On' } : { tone: 'off', label: 'Off' }}
    >
      {error ? <div className="text-sm text-red-300">{error}</div> : null}

      <label className="flex cursor-pointer items-start gap-2.5 rounded-md border border-white/10 bg-white/[0.02] px-3 py-2.5 text-sm text-slate-300 hover:bg-white/[0.04]">
        <input type="checkbox" checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} className="mt-0.5 h-4 w-4 accent-[#f16825]" />
        <span>Write a report every day<span className="block text-xs text-slate-500">Off means no daily report is created; reports you save by hand are not affected.</span></span>
      </label>

      <div className="grid gap-4 sm:grid-cols-2">
        <label className="block text-sm text-slate-400">
          Keep daily reports for
          <select value={form.retentionDays} onChange={(event) => setForm({ ...form, retentionDays: Number(event.target.value) })} className={cardSelect}>
            {RETENTION.map((days) => <option key={days} value={days}>{days} days</option>)}
          </select>
          <span className="mt-1 block text-xs text-slate-600">Older daily reports are deleted automatically. Reports you saved yourself and escalations are kept until you delete them.</span>
        </label>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <button type="button" onClick={() => void save()} disabled={busy} className={saveButton}>
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}Save
        </button>
        {message ? <span className={`text-sm ${message.tone === 'ok' ? 'text-emerald-300' : 'text-red-300'}`}>{message.text}</span> : null}
      </div>

      <p className="text-xs text-slate-600">To have it emailed out each morning as well, turn that on under &ldquo;Email a report to seniors&rdquo; below.</p>
    </SettingsCard>
  );
}

const link = 'inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.04] px-3 py-1.5 text-sm text-slate-200 hover:bg-white/[0.08]';

export function ReportSettingsPage() {
  return (
    <PageFrame
      eyebrow="Reporting"
      title="Report Settings"
      description="Set up once: the report that writes itself every night, the people reports are emailed to, and the summary posted to Discord. Nothing here changes a report you have already saved."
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
