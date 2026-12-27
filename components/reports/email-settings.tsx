"use client";

import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, ExternalLink, Loader2, Mail, Send, Server } from 'lucide-react';
import { useApi } from '@/components/soc/use-api';
import { RecipientInput } from './recipient-input';
import { SettingsCard, cardField, secondaryButton } from './settings-ui';
import type { EmailSettings } from '@/lib/wazuh/platform-settings';
import { HelpTip } from '@/components/soc/help-tip';
import { useTimezoneFormat } from './reports-page';
import { SaveButton, useDirty } from '@/components/soc/save-button';

// Who reports are emailed to by default, and the team webmail link. The mail server itself (host,
// mailbox, password) is a server environment setting — shown here only as "set up / not set up".

type SentAs = { from: string; replyTo: string | null; mailbox: string; sender: { name: string; email: string } | null };
type DailyEmailRun = { at: string; ok: boolean; to: string[]; error?: string };
type Payload = { status: string; email: EmailSettings; smtp: { configured: boolean; host: string; from: string }; sentAs?: SentAs; lastDailyEmail?: DailyEmailRun | null; timezone?: string };

const HOURS = Array.from({ length: 24 }, (_, hour) => hour);
const list = (value: string) => value.split(/[\s,;]+/).map((item) => item.trim()).filter(Boolean);

export function EmailSettingsCard() {
  const [tick, setTick] = useState(0);
  const { data, error } = useApi<Payload>('/api/reports/email/settings', tick);
  const [form, setForm] = useState({ to: '', cc: '', dailyEnabled: false, sendHour: '' as string, webmailUrl: '' });
  const [busy, setBusy] = useState<'save' | 'test' | null>(null);
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);

  useEffect(() => {
    if (data?.email) setForm({ to: data.email.to.join(', '), cc: data.email.cc.join(', '), dailyEnabled: data.email.dailyEnabled, sendHour: data.email.sendHour == null ? '' : String(data.email.sendHour), webmailUrl: data.email.webmailUrl });
  }, [data?.email]);

  const call = async (kind: 'save' | 'test') => {
    setBusy(kind);
    setMessage(null);
    try {
      const response = await fetch(kind === 'save' ? '/api/reports/email/settings' : '/api/reports/email/test', {
        method: kind === 'save' ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(kind === 'save' ? { to: list(form.to), cc: list(form.cc), dailyEnabled: form.dailyEnabled, sendHour: form.sendHour === '' ? null : Number(form.sendHour), webmailUrl: form.webmailUrl } : { to: list(form.to).slice(0, 1) })
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      setMessage(kind === 'save' ? null : { tone: 'ok', text: `Test email sent to ${list(form.to)[0]}.` });
      if (kind === 'save') setTick((value) => value + 1);
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Request failed' });
    } finally {
      setBusy(null);
    }
  };

  const smtp = data?.smtp;
  const sentAs = data?.sentAs;
  const lastRun = data?.lastDailyEmail ?? null;
  // Compared as parsed lists, so a stray comma while typing is not counted as a change.
  const dirty = useDirty(
    { to: list(form.to), cc: list(form.cc), dailyEnabled: form.dailyEnabled, sendHour: form.sendHour === '' ? null : Number(form.sendHour), webmailUrl: form.webmailUrl },
    data?.email ? { to: data.email.to, cc: data.email.cc, dailyEnabled: data.email.dailyEnabled, sendHour: data.email.sendHour, webmailUrl: data.email.webmailUrl } : null
  );
  const when = useTimezoneFormat(data?.timezone ?? 'Asia/Dhaka');

  return (
    <SettingsCard
      icon={Mail}
      title="Email a report to seniors"
      help="Who report emails go to by default. You can still change them on each email."
      state={smtp ? (smtp.configured ? { tone: 'on', label: 'Mail server ready' } : { tone: 'warn', label: 'Mail server not set up' }) : undefined}
    >
      {error ? <div className="text-sm text-red-300">{error}</div> : null}

      {smtp && !smtp.configured ? (
        <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/[0.07] px-3 py-2 text-sm text-amber-100">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <span>The dashboard cannot send mail yet. Add the mailbox&rsquo;s SMTP settings to the server environment and restart the app.</span>
        </div>
      ) : null}

      <div className="grid gap-4 lg:grid-cols-2">
        <label className="block text-sm text-slate-400">
          Default recipients (To)
          <RecipientInput value={form.to} onChange={(to) => setForm((current) => ({ ...current, to }))} placeholder="Type a name or email…" className={cardField} />
        </label>
        <label className="block text-sm text-slate-400">
          CC
          <RecipientInput value={form.cc} onChange={(cc) => setForm((current) => ({ ...current, cc }))} placeholder="Type a name or email…" className={cardField} />
        </label>
        <label className="block text-sm text-slate-400 lg:col-span-2">
          <span className="flex items-center gap-1.5">
            Team webmail link
            <HelpTip text="Opened by “Open webmail” when you send an email by hand." />
          </span>
          <div className="flex gap-2">
            <input value={form.webmailUrl} onChange={(event) => setForm({ ...form, webmailUrl: event.target.value })} className={cardField} />
            {form.webmailUrl ? <a href={form.webmailUrl} target="_blank" rel="noopener noreferrer" title="Open webmail" className="mt-1 inline-flex items-center rounded-md border border-white/10 px-3 text-slate-300 hover:bg-white/[0.06]"><ExternalLink className="h-4 w-4" /></a> : null}
          </div>
        </label>
      </div>

      <div className="space-y-2 rounded-md border border-white/10 bg-white/[0.02] px-3 py-2.5">
        <label className="flex cursor-pointer items-start gap-2.5 text-sm text-slate-300">
          <input type="checkbox" checked={form.dailyEnabled} onChange={(event) => setForm({ ...form, dailyEnabled: event.target.checked })} className="mt-0.5 h-4 w-4 accent-brand-500" />
          <span className="inline-flex flex-wrap items-center gap-1.5">
            Email the daily report to them automatically
            <HelpTip text="Sent with the PDF attached as soon as the report is written. Nobody has to click anything." />
          </span>
        </label>
        {form.dailyEnabled ? (
          <label className="block text-sm text-slate-400">
            Send it
            <select value={form.sendHour} onChange={(event) => setForm({ ...form, sendHour: event.target.value })} className={cardField}>
              <option value="">As soon as the report is ready</option>
              {HOURS.map((hour) => <option key={hour} value={hour}>{`At ${String(hour).padStart(2, '0')}:00`}</option>)}
            </select>
          </label>
        ) : null}
        {/* Nobody is watching when this runs, so the last attempt is reported here. */}
        {form.dailyEnabled && lastRun ? (
          lastRun.ok ? (
            <p className="flex items-start gap-2 text-xs text-emerald-300/80">
              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>Last sent {when(lastRun.at)} to {lastRun.to.slice(0, 2).join(', ')}{lastRun.to.length > 2 ? ` +${lastRun.to.length - 2}` : ''}.</span>
            </p>
          ) : (
            <p className="flex items-start gap-2 text-xs text-red-300">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>Last one failed {when(lastRun.at)} — {lastRun.error ?? 'the mail server refused it'}. The report is still in the archive.</span>
            </p>
          )
        ) : null}
        {form.dailyEnabled && !lastRun ? <p className="text-xs text-slate-500">Nothing sent automatically yet.</p> : null}
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <SaveButton dirty={dirty} busy={busy === 'save'} disabled={busy !== null} onClick={() => void call('save')} />
        <button type="button" onClick={() => void call('test')} disabled={busy !== null || !smtp?.configured || !list(form.to).length} title={smtp?.configured ? 'Sends a short test to the first recipient' : 'The mail server is not set up yet'} className={secondaryButton}>
          {busy === 'test' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}Send test email
        </button>
        {message ? <span className={`text-sm ${message.tone === 'ok' ? 'text-emerald-300' : 'text-red-300'}`}>{message.text}</span> : null}
      </div>

      {smtp?.configured ? (
        <details className="rounded-md border border-white/10 bg-white/[0.02]">
          <summary className="flex cursor-pointer items-center gap-2 px-3 py-2 text-sm text-slate-300 hover:text-white">
            <Server className="h-4 w-4 shrink-0 text-slate-500" />How mail leaves the dashboard
          </summary>
          <div className="space-y-2 border-t border-white/10 px-3 py-2.5 text-xs text-slate-500">
            <p>
              The dashboard signs in to one shared mailbox on the mail server and sends everything through it:
              {' '}<span className="break-all text-slate-300">{smtp.from}</span> on <span className="break-all text-slate-400">{smtp.host}</span>.
              {' '}That is a server setting (SMTP_USER), not your account — it stays the same for every analyst.
            </p>
            {sentAs ? (
              sentAs.sender ? (
                <p>
                  Readers still see <span className="break-all text-slate-300">{sentAs.sender.name} &lt;{sentAs.sender.email}&gt;</span> as the sender of reports you send, and replies come back to you.
                </p>
              ) : (
                <p className="text-amber-300/80">
                  Your account has no email address, so reports you send show <span className="break-all text-slate-300">{sentAs.mailbox}</span> as the sender. Add your address on Users &amp; Roles.
                </p>
              )
            ) : null}
            <p>The automatic daily report has no one signed in behind it, so it always goes out as the shared mailbox.</p>
          </div>
        </details>
      ) : null}
    </SettingsCard>
  );
}
