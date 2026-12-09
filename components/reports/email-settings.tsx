"use client";

import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, ExternalLink, Loader2, Mail, Save, Send } from 'lucide-react';
import { useApi } from '@/components/soc/use-api';
import { RecipientInput } from './recipient-input';
import type { EmailSettings } from '@/lib/wazuh/platform-settings';

// Default senior recipients, the daily-report email, and the team webmail link. The SMTP server and
// password are server environment settings and are only shown as "set up / not set up" here.

type SentAs = { from: string; replyTo: string | null; mailbox: string; sender: { name: string; email: string } | null };
type Payload = { status: string; email: EmailSettings; smtp: { configured: boolean; host: string; from: string }; sentAs?: SentAs };

const field = 'mt-1 w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40';
const list = (value: string) => value.split(/[\s,;]+/).map((item) => item.trim()).filter(Boolean);

export function EmailSettingsCard() {
  const [tick, setTick] = useState(0);
  const { data, error } = useApi<Payload>('/api/reports/email/settings', tick);
  const [form, setForm] = useState({ to: '', cc: '', dailyEnabled: false, webmailUrl: '' });
  const [busy, setBusy] = useState<'save' | 'test' | null>(null);
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);

  useEffect(() => {
    if (data?.email) setForm({ to: data.email.to.join(', '), cc: data.email.cc.join(', '), dailyEnabled: data.email.dailyEnabled, webmailUrl: data.email.webmailUrl });
  }, [data?.email]);

  const call = async (kind: 'save' | 'test') => {
    setBusy(kind);
    setMessage(null);
    try {
      const response = await fetch(kind === 'save' ? '/api/reports/email/settings' : '/api/reports/email/test', {
        method: kind === 'save' ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(kind === 'save' ? { to: list(form.to), cc: list(form.cc), dailyEnabled: form.dailyEnabled, webmailUrl: form.webmailUrl } : { to: list(form.to).slice(0, 1) })
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      setMessage({
        tone: 'ok',
        text: kind === 'save' ? 'Saved.' : `Test email sent to ${list(form.to)[0]}${payload?.sentAs?.from ? ` from ${payload.sentAs.from}` : ''}.`
      });
      if (kind === 'save') setTick((value) => value + 1);
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Request failed' });
    } finally {
      setBusy(null);
    }
  };

  const smtp = data?.smtp;
  const sentAs = data?.sentAs;

  return (
    <section className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel">
      <div className="flex items-start gap-3">
        <Mail className="mt-0.5 h-5 w-5 shrink-0 text-brand-300" />
        <div className="min-w-0 flex-1">
          <h2 className="text-base font-semibold text-white">Email to seniors</h2>
          <p className="mt-0.5 text-sm text-slate-500">Reports and escalations are emailed from the team mailbox with the PDF attached. These addresses are filled in by default; you can change them on each email.</p>
        </div>
      </div>

      {error ? <div className="mt-3 text-sm text-red-300">{error}</div> : null}
      {smtp ? (
        smtp.configured ? (
          <div className="mt-4 flex items-start gap-2 text-sm text-emerald-300"><CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" /><span className="min-w-0 break-words">Sending from <span className="break-all font-medium">{smtp.from}</span> via <span className="break-all">{smtp.host}</span></span></div>
        ) : (
          <div className="mt-4 flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/[0.07] px-3 py-2 text-sm text-amber-100">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <span>The mail server is not set up yet, so emails cannot be sent from the dashboard. Until then &ldquo;Email to senior&rdquo; helps you send it from webmail. To turn it on, add the mailbox&rsquo;s SMTP settings (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS) to the server environment and restart the app.</span>
          </div>
        )
      ) : null}

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <label className="block text-sm text-slate-400">
          Default recipients (To)
          <RecipientInput value={form.to} onChange={(to) => setForm((current) => ({ ...current, to }))} placeholder="Type a name or email…" className={field} />
        </label>
        <label className="block text-sm text-slate-400">
          CC
          <RecipientInput value={form.cc} onChange={(cc) => setForm((current) => ({ ...current, cc }))} placeholder="Type a name or email…" className={field} />
        </label>
        <label className="block text-sm text-slate-400 lg:col-span-2">
          Team webmail
          <div className="flex gap-2">
            <input value={form.webmailUrl} onChange={(event) => setForm({ ...form, webmailUrl: event.target.value })} className={field} />
            {form.webmailUrl ? <a href={form.webmailUrl} target="_blank" rel="noopener noreferrer" title="Open webmail" className="mt-1 inline-flex items-center rounded-md border border-white/10 px-3 text-slate-300 hover:bg-white/[0.06]"><ExternalLink className="h-4 w-4" /></a> : null}
          </div>
        </label>
        <div className="lg:col-span-2 rounded-md border border-white/10 bg-white/[0.02] p-3 text-sm">
          <span className="block text-slate-300">Who a report looks like it came from</span>
          {sentAs ? (
            sentAs.sender ? (
              <p className="mt-1 text-xs text-slate-500">
                Reports you send go out from <span className="break-all text-slate-300">{sentAs.sender.name} &lt;{sentAs.sender.email}&gt;</span>, and replies come back to you.
              </p>
            ) : (
              <p className="mt-1 text-xs text-amber-300/80">
                Your account has no email address, so your reports go out as <span className="break-all text-slate-300">{sentAs.mailbox}</span>. Add one on Users &amp; Roles.
              </p>
            )
          ) : null}
          <p className="mt-1 text-xs text-slate-600">
            The mail is always delivered through the team mailbox {smtp?.from ? <span className="break-all">({smtp.from})</span> : null} — that is the only account the server signs in with. The scheduled daily report always goes out as the mailbox.
          </p>
        </div>

        <label className="flex items-center gap-2 text-sm text-slate-300 lg:col-span-2">
          <input type="checkbox" checked={form.dailyEnabled} onChange={(event) => setForm({ ...form, dailyEnabled: event.target.checked })} className="h-4 w-4 accent-[#f16825]" />
          Email the daily report (PDF) to these recipients every morning, as soon as it is created
        </label>
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-3">
        <button type="button" onClick={() => void call('save')} disabled={busy !== null} className="inline-flex items-center gap-2 rounded-md bg-brand-500 px-4 py-1.5 text-sm font-medium text-white hover:bg-brand-600 disabled:opacity-60">
          {busy === 'save' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}Save
        </button>
        <button type="button" onClick={() => void call('test')} disabled={busy !== null || !smtp?.configured || !list(form.to).length} title={smtp?.configured ? 'Sends a short test to the first recipient' : 'Set up SMTP first'} className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.04] px-4 py-1.5 text-sm text-slate-200 hover:bg-white/[0.08] disabled:opacity-50">
          {busy === 'test' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}Send test email
        </button>
        {message ? <span className={`text-sm ${message.tone === 'ok' ? 'text-emerald-300' : 'text-red-300'}`}>{message.text}</span> : null}
      </div>
    </section>
  );
}
