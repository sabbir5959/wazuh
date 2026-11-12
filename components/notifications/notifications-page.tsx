"use client";

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { CheckCircle2, ChevronDown, Loader2, Mail, MessageSquare, Save, Send, XCircle } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { useApi } from '@/components/soc/use-api';
import { timeAgo } from '@/lib/wazuh/priority';
import type { DeliveryLogEntry } from '@/lib/wazuh/notification-settings';

type Estimate = Array<{ level: number; groups: number; alerts: number; top: Array<{ ruleId: string; description: string; agent: string; count: number; level: number }> }>;

type Payload = {
  status: 'connected' | 'error';
  message?: string;
  settings: {
    discord: { enabled: boolean; mention: string; configured: boolean; webhookMasked: string };
    minLevel: number;
    cooldownMinutes: number;
    mutedRules: string[];
    updatedAt: string | null;
    updatedBy: string | null;
  };
  state: { lastCheckedAt: string | null; log: DeliveryLogEntry[] };
  estimate: Estimate | null;
};

const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';
const FIELD = 'mt-1 w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40';
const LEVELS = [
  { value: 10, label: 'Level 10+ — high and critical' },
  { value: 12, label: 'Level 12+ — critical (recommended)' },
  { value: 14, label: 'Level 14+ — severe critical only' },
  { value: 15, label: 'Level 15 — maximum only' }
];
const COOLDOWNS = [15, 30, 60, 120, 240];

function Step({ n, title, children }: { n: number; title: string; children: React.ReactNode }) {
  return (
    <div className="flex gap-3">
      <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-brand-500/40 bg-brand-500/10 text-xs font-semibold text-brand-200">{n}</span>
      <div className="min-w-0 flex-1">
        <div className="text-sm font-medium text-white">{title}</div>
        <div className="mt-1 text-sm text-slate-400">{children}</div>
      </div>
    </div>
  );
}

export function NotificationsPage() {
  const [tick, setTick] = useState(0);
  const { data, initialLoading, error } = useApi<Payload>('/api/notifications', tick);

  const [enabled, setEnabled] = useState(false);
  const [webhook, setWebhook] = useState('');
  const [mention, setMention] = useState('');
  const [minLevel, setMinLevel] = useState(12);
  const [cooldown, setCooldown] = useState(30);
  const [muted, setMuted] = useState('');
  const [busy, setBusy] = useState<'save' | 'test' | null>(null);
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);
  const [showHelp, setShowHelp] = useState(false);

  // Load saved values into the form once (and again after a save).
  useEffect(() => {
    if (!data?.settings) return;
    const s = data.settings;
    setEnabled(s.discord.enabled);
    setMention(s.discord.mention.replace(/^<@&(\d+)>$/, '$1'));
    setMinLevel(s.minLevel);
    setCooldown(s.cooldownMinutes);
    setMuted(s.mutedRules.join(', '));
    setWebhook('');
    setShowHelp(!s.discord.configured);
  }, [data?.settings]);

  const settings = data?.settings;
  const estimate = data?.estimate?.find((row) => row.level === minLevel) ?? null;

  const request = async (kind: 'save' | 'test') => {
    setBusy(kind);
    setMessage(null);
    try {
      const response = await fetch(kind === 'save' ? '/api/notifications' : '/api/notifications/test', {
        method: kind === 'save' ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(kind === 'save'
          ? { discord: { enabled, webhookUrl: webhook, mention }, minLevel, cooldownMinutes: cooldown, mutedRules: muted.split(/[\s,]+/).filter(Boolean) }
          : { webhookUrl: webhook })
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      setMessage({ tone: 'ok', text: kind === 'save' ? (enabled ? 'Saved. Discord delivery is on; new alerts are checked every minute.' : 'Saved. Discord delivery is off.') : 'Test message sent. Check your Discord channel.' });
      setTick((value) => value + 1);
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Request failed' });
    } finally {
      setBusy(null);
    }
  };

  const active = Boolean(settings?.discord.enabled && settings.discord.configured);

  return (
    <PageFrame
      eyebrow="Response"
      title="Notifications"
      description="Send critical Wazuh alerts to your team's Discord channel. The dashboard checks for new alerts every minute."
      actions={
        settings ? (
          <div className={`inline-flex items-center gap-2 rounded-md border px-3 py-2 text-sm ${active ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200' : 'border-white/10 bg-white/[0.03] text-slate-400'}`}>
            <span className={`h-2 w-2 rounded-full ${active ? 'bg-emerald-400' : 'bg-slate-500'}`} />
            {active ? `Delivering to Discord${data?.state.lastCheckedAt ? ` · checked ${timeAgo(data.state.lastCheckedAt)}` : ''}` : 'Delivery is off'}
          </div>
        ) : null
      }
    >
      {error || data?.status === 'error' ? <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-200">{error ?? data?.message}</div> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading notification settings…</div> : null}

      {settings ? (
        <section className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_360px]">
          <div className="min-w-0 space-y-5">
            {/* Discord channel */}
            <div className={PANEL}>
              <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
                <div className="flex items-center gap-3">
                  <span className="rounded-md border border-indigo-400/30 bg-indigo-500/10 p-2 text-indigo-300"><MessageSquare className="h-5 w-5" /></span>
                  <div>
                    <h2 className="text-base font-semibold text-white">Discord</h2>
                    <p className="text-xs text-slate-500">{settings.discord.configured ? `Webhook saved: ${settings.discord.webhookMasked}` : 'No webhook saved yet'}</p>
                  </div>
                </div>
                <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-300">
                  <input type="checkbox" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} className="h-4 w-4 accent-brand-500" />
                  Send alerts to Discord
                </label>
              </div>

              <button type="button" onClick={() => setShowHelp((value) => !value)} className="mb-3 inline-flex items-center gap-1 text-sm text-brand-300 hover:text-brand-200">
                <ChevronDown className={`h-4 w-4 transition ${showHelp ? 'rotate-180' : ''}`} /> How to get a webhook URL
              </button>
              {showHelp ? (
                <div className="mb-4 space-y-3 rounded-md border border-white/10 bg-white/[0.02] p-4">
                  <Step n={1} title="Open the channel settings">In Discord, hover the channel that should receive alerts (e.g. #soc-alerts) and click the gear icon (Edit Channel). You need the Manage Webhooks permission.</Step>
                  <Step n={2} title="Create a webhook">Go to Integrations → Webhooks → New Webhook. Name it e.g. &ldquo;Wazuh SOC&rdquo;.</Step>
                  <Step n={3} title="Copy the URL and paste it below">Click &ldquo;Copy Webhook URL&rdquo;, paste it here, press Send test, then Save. Treat the URL like a password: anyone with it can post to the channel.</Step>
                </div>
              ) : null}

              <div className="grid gap-4 md:grid-cols-2">
                <label className="block text-sm text-slate-400 md:col-span-2">
                  Webhook URL {settings.discord.configured ? <span className="text-slate-600">(leave empty to keep the saved one)</span> : null}
                  <input value={webhook} onChange={(event) => setWebhook(event.target.value)} type="password" autoComplete="off" placeholder={settings.discord.configured ? settings.discord.webhookMasked : 'https://discord.com/api/webhooks/…'} className={`${FIELD} font-mono`} />
                </label>
                <label className="block text-sm text-slate-400">
                  Ping <span className="text-slate-600">(optional)</span>
                  <input value={mention} onChange={(event) => setMention(event.target.value)} placeholder="@here, or a role ID" className={FIELD} />
                  <span className="mt-1 block text-xs text-slate-600">Role ID: Server Settings → Roles → right-click role → Copy Role ID.</span>
                </label>
                <div className="flex items-end">
                  <button type="button" disabled={busy !== null || (!webhook.trim() && !settings.discord.configured)} onClick={() => void request('test')} className="inline-flex items-center gap-2 rounded-md border border-white/10 px-4 py-2.5 text-sm text-slate-200 hover:bg-white/[0.06] disabled:opacity-50">
                    {busy === 'test' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />} Send test message
                  </button>
                </div>
              </div>
            </div>

            {/* What to send */}
            <div className={PANEL}>
              <h2 className="text-base font-semibold text-white">What to send</h2>
              <p className="mt-0.5 text-xs text-slate-500">Alerts are grouped by rule and agent, so a rule firing 150 times is one Discord message.</p>
              <div className="mt-4 grid gap-4 md:grid-cols-2">
                <label className="block text-sm text-slate-400">
                  Minimum alert level
                  <select value={minLevel} onChange={(event) => setMinLevel(Number(event.target.value))} className={FIELD}>
                    {LEVELS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
                  </select>
                </label>
                <label className="block text-sm text-slate-400">
                  Repeat the same alert at most every
                  <select value={cooldown} onChange={(event) => setCooldown(Number(event.target.value))} className={FIELD}>
                    {COOLDOWNS.map((minutes) => <option key={minutes} value={minutes}>{minutes < 60 ? `${minutes} minutes` : `${minutes / 60} hour${minutes === 60 ? '' : 's'}`}</option>)}
                  </select>
                  <span className="mt-1 block text-xs text-slate-600">Alerts held back are counted in the next message.</span>
                </label>
                <label className="block text-sm text-slate-400">
                  Never send these rule IDs <span className="text-slate-600">(optional)</span>
                  <input value={muted} onChange={(event) => setMuted(event.target.value)} placeholder="e.g. 5108, 100514" className={FIELD} />
                </label>
                <div className="text-sm text-slate-400">
                  Dashboard link in messages
                  <div className="mt-1 text-xs text-slate-500">Message titles open this dashboard&apos;s Alerts page. The link is set once for the whole platform on the <Link href="/settings" className="text-brand-300 hover:text-brand-200">Settings</Link> page.</div>
                </div>
              </div>

              {estimate ? (
                <div className="mt-4 rounded-md border border-white/10 bg-white/[0.02] p-4 text-sm">
                  <div className="text-slate-300">
                    In the last 24 hours this would have sent about <span className="font-semibold text-white">{estimate.groups}</span> notification{estimate.groups === 1 ? '' : 's'} ({estimate.alerts.toLocaleString()} alerts).
                  </div>
                  {estimate.top.length ? (
                    <ul className="mt-2 space-y-1 text-xs text-slate-400">
                      {estimate.top.map((row) => <li key={`${row.ruleId}-${row.agent}`} className="truncate">L{row.level} · {row.description} — {row.agent} <span className="text-slate-500">({row.count})</span></li>)}
                    </ul>
                  ) : null}
                </div>
              ) : null}
            </div>

            {/* Email placeholder */}
            <div className={`${PANEL} opacity-60`}>
              <div className="flex items-center gap-3">
                <span className="rounded-md border border-white/10 bg-white/[0.04] p-2 text-slate-400"><Mail className="h-5 w-5" /></span>
                <div>
                  <h2 className="text-base font-semibold text-white">Email</h2>
                  <p className="text-xs text-slate-500">Coming later. The same alerts and rules above will apply.</p>
                </div>
              </div>
            </div>

            <div className="flex justify-end">
              <button type="button" disabled={busy !== null} onClick={() => void request('save')} className="inline-flex items-center gap-2 rounded-md border border-brand-500/40 bg-brand-500/15 px-5 py-2.5 text-sm font-medium text-brand-100 hover:bg-brand-500/25 disabled:opacity-50">
                {busy === 'save' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />} Save settings
              </button>
            </div>
            {message ? <div className={`rounded-md border px-3 py-2 text-sm ${message.tone === 'error' ? 'border-red-500/30 bg-red-500/10 text-red-200' : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'}`}>{message.text}</div> : null}
            {settings.updatedAt ? <p className="text-xs text-slate-500">Last changed by {settings.updatedBy ?? 'unknown'} {timeAgo(settings.updatedAt)}.</p> : null}
          </div>

          {/* Delivery log */}
          <aside className={`${PANEL} h-fit`}>
            <h2 className="text-base font-semibold text-white">Delivery log</h2>
            <p className="mt-0.5 text-xs text-slate-500">Last {data?.state.log.length ?? 0} deliveries and errors</p>
            <ul className="mt-4 space-y-3">
              {(data?.state.log ?? []).length === 0 ? <li className="text-sm text-slate-500">Nothing sent yet.</li> : null}
              {(data?.state.log ?? []).map((entry, index) => (
                <li key={`${entry.at}-${index}`} className="flex gap-2 text-sm">
                  {entry.ok ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" /> : <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />}
                  <div className="min-w-0">
                    <div className="text-slate-200">{entry.summary}</div>
                    {entry.error ? <div className="text-xs text-red-300">{entry.error}</div> : null}
                    <div className="text-xs text-slate-500" title={new Date(entry.at).toLocaleString()}>{entry.kind === 'test' ? 'Test · ' : ''}{timeAgo(entry.at)}</div>
                  </div>
                </li>
              ))}
            </ul>
          </aside>
        </section>
      ) : null}
    </PageFrame>
  );
}
