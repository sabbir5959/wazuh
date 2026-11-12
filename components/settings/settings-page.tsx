"use client";

import { useEffect, useMemo, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { AlertTriangle, CheckCircle2, CircleSlash, Loader2, RefreshCw, Save, XCircle } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { useApi } from '@/components/soc/use-api';
import { timeAgo } from '@/lib/wazuh/priority';
import type { PlatformSettings } from '@/lib/wazuh/platform-settings';

type CheckStatus = 'ok' | 'warn' | 'error' | 'off';
type Check = { status: CheckStatus; detail: string };

type Payload = {
  status: 'connected' | 'error';
  message?: string;
  updatedAt: string;
  settings: PlatformSettings;
  health: {
    app: { version: string; node: string };
    manager: Check & { version: string | null; nodes: Array<{ name: string; ip: string; status: string; role: string }> };
    indexer: Check & { lastAlert: string | null; nodes: number | null };
    agents: Check;
    geoip: Check & { databases: Array<{ file: string; present: boolean; updatedAt: string | null }> };
    feeds: Array<{ name: string; configured: boolean; envVar: string; signup: string }>;
    discord: Check;
    dataDir: Check;
  };
};

const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';
const FIELD = 'mt-1 w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40';
const COMMON_ZONES = ['Asia/Dhaka', 'UTC', 'Asia/Kolkata', 'Asia/Singapore', 'Asia/Dubai', 'Europe/London', 'America/New_York'];

// Icon + word for each state, so status is never shown by color alone.
const STATUS: Record<CheckStatus, { icon: typeof CheckCircle2; label: string; className: string }> = {
  ok: { icon: CheckCircle2, label: 'OK', className: 'text-emerald-400' },
  warn: { icon: AlertTriangle, label: 'Attention', className: 'text-amber-400' },
  error: { icon: XCircle, label: 'Down', className: 'text-red-400' },
  off: { icon: CircleSlash, label: 'Not set up', className: 'text-slate-500' }
};

function HealthRow({ name, check, children }: { name: string; check: Check; children?: ReactNode }) {
  const state = STATUS[check.status];
  return (
    <li className="flex items-start gap-3 border-b border-white/5 py-3 last:border-0">
      <state.icon className={`mt-0.5 h-5 w-5 shrink-0 ${state.className}`} aria-hidden />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-baseline gap-x-2">
          <span className="font-medium text-white">{name}</span>
          <span className={`text-xs ${state.className}`}>{state.label}</span>
        </div>
        <div className="text-sm text-slate-400">{check.detail}</div>
        {children}
      </div>
    </li>
  );
}

function zoneList(current: string) {
  let all: string[] = [];
  try {
    all = (Intl as unknown as { supportedValuesOf?: (key: string) => string[] }).supportedValuesOf?.('timeZone') ?? [];
  } catch {
    all = [];
  }
  return [...new Set([current, ...COMMON_ZONES, ...all].filter(Boolean))];
}

export function SettingsPage() {
  const [tick, setTick] = useState(0);
  const { data, initialLoading, loading, error } = useApi<Payload>('/api/settings', tick);
  const [orgName, setOrgName] = useState('');
  const [timezone, setTimezone] = useState('Asia/Dhaka');
  const [dashboardUrl, setDashboardUrl] = useState('');
  const [busy, setBusy] = useState(false);
  const [origin, setOrigin] = useState('');
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);

  useEffect(() => {
    if (!data?.settings) return;
    setOrgName(data.settings.orgName);
    setTimezone(data.settings.timezone);
    setDashboardUrl(data.settings.dashboardUrl);
  }, [data?.settings]);

  useEffect(() => setOrigin(window.location.origin), []);

  const zones = useMemo(() => zoneList(timezone), [timezone]);
  const health = data?.health;
  const settings = data?.settings;
  const dirty = settings ? orgName !== settings.orgName || timezone !== settings.timezone || dashboardUrl !== settings.dashboardUrl : false;

  const save = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const response = await fetch('/api/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ orgName, timezone, dashboardUrl }) });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      setMessage({ tone: 'ok', text: 'Settings saved.' });
      setTick((value) => value + 1);
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Request failed' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <PageFrame
      eyebrow="Reporting"
      title="Settings"
      description="Platform-wide settings used by reports and Discord messages, and a health check of every service the dashboard depends on."
      actions={
        <button type="button" onClick={() => setTick((value) => value + 1)} className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.04] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.08]">
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />Re-check
        </button>
      }
    >
      {error || data?.status === 'error' ? <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-200">{error ?? data?.message}</div> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Checking services…</div> : null}

      {settings && health ? (
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
          <section className={PANEL}>
            <h2 className="text-base font-semibold text-white">General</h2>
            <div className="mt-4 space-y-4">
              <label className="block text-sm text-slate-400">
                Organisation name
                <input value={orgName} onChange={(event) => setOrgName(event.target.value)} maxLength={80} className={FIELD} />
                <span className="mt-1 block text-xs text-slate-600">Shown on report headers and Discord summaries.</span>
              </label>
              <label className="block text-sm text-slate-400">
                Timezone
                <select value={timezone} onChange={(event) => setTimezone(event.target.value)} className={FIELD}>
                  {zones.map((zone) => <option key={zone} value={zone}>{zone}</option>)}
                </select>
                <span className="mt-1 block text-xs text-slate-600">Used for report times and the scheduled summary hour. Pages still show times in your browser&apos;s timezone.</span>
              </label>
              <label className="block text-sm text-slate-400">
                Dashboard link
                <input value={dashboardUrl} onChange={(event) => setDashboardUrl(event.target.value)} placeholder="https://soc.paynext.local" className={FIELD} />
                <span className="mt-1 flex flex-wrap gap-x-2 text-xs text-slate-600">
                  The address analysts open this dashboard on. Discord messages link back to it; leave empty for no links.
                  {origin && dashboardUrl !== origin ? <button type="button" onClick={() => setDashboardUrl(origin)} className="text-brand-300 hover:text-brand-200">Use {origin}</button> : null}
                </span>
              </label>
            </div>
            <div className="mt-5 flex flex-wrap items-center gap-3">
              <button type="button" onClick={() => void save()} disabled={busy || !dirty} className="inline-flex items-center gap-2 rounded-md bg-brand-500 px-4 py-2 text-sm font-medium text-white hover:bg-brand-600 disabled:opacity-50">
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}Save
              </button>
              {message ? <span className={`text-sm ${message.tone === 'ok' ? 'text-emerald-300' : 'text-red-300'}`}>{message.text}</span> : null}
              {settings.updatedAt ? <span className="text-xs text-slate-500">Last changed {timeAgo(settings.updatedAt)} by {settings.updatedBy ?? 'admin'}</span> : null}
            </div>

            <div className="mt-6 border-t border-white/10 pt-4 text-sm text-slate-400">
              <div className="font-medium text-slate-300">Configured elsewhere</div>
              <ul className="mt-2 space-y-1">
                <li><Link href="/notifications" className="text-brand-300 hover:text-brand-200">Notifications</Link> — Discord webhook and which alerts are sent</li>
                <li><Link href="/reports" className="text-brand-300 hover:text-brand-200">Reports</Link> — scheduled daily / weekly summary</li>
                <li>Wazuh, Indexer and threat-intel API keys — server environment (<span className="font-mono text-xs">.env</span>), applied on container restart</li>
              </ul>
              <div className="mt-3 text-xs text-slate-500">Dashboard v{health.app.version} · Node {health.app.node} · checked {timeAgo(data.updatedAt)}</div>
            </div>
          </section>

          <section className={PANEL}>
            <h2 className="text-base font-semibold text-white">Platform health</h2>
            <ul className="mt-2">
              <HealthRow name="Wazuh Manager API" check={health.manager}>
                {health.manager.nodes.length ? (
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    {health.manager.nodes.map((node) => <span key={node.name} className="rounded border border-white/10 bg-white/[0.03] px-2 py-0.5 text-xs text-slate-300">{node.name} · {node.role} · {node.ip}</span>)}
                  </div>
                ) : null}
              </HealthRow>
              <HealthRow name="Wazuh Indexer" check={health.indexer}>
                <div className="text-xs text-slate-500">
                  {health.indexer.nodes != null ? `${health.indexer.nodes} node${health.indexer.nodes === 1 ? '' : 's'} · ` : ''}
                  Latest alert {health.indexer.lastAlert ? timeAgo(health.indexer.lastAlert) : '—'}
                </div>
              </HealthRow>
              <HealthRow name="Agents" check={health.agents}>
                <Link href="/agents" className="text-xs text-brand-300 hover:text-brand-200">Open agents</Link>
              </HealthRow>
              <HealthRow name="GeoIP (MaxMind GeoLite2)" check={health.geoip}>
                <div className="mt-1 flex flex-wrap gap-3 text-xs text-slate-500">
                  {health.geoip.databases.map((db) => <span key={db.file}>{db.file}: {db.present ? `updated ${timeAgo(db.updatedAt as string)}` : 'missing'}</span>)}
                </div>
              </HealthRow>
              <HealthRow
                name="Threat intelligence feeds"
                check={{
                  status: health.feeds.every((feed) => feed.configured) ? 'ok' : health.feeds.some((feed) => feed.configured) ? 'warn' : 'off',
                  detail: `${health.feeds.filter((feed) => feed.configured).length} of ${health.feeds.length} API keys set`
                }}
              >
                <ul className="mt-1 space-y-0.5 text-xs">
                  {health.feeds.map((feed) => (
                    <li key={feed.name} className="flex flex-wrap items-center gap-x-2">
                      {feed.configured ? <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" aria-hidden /> : <CircleSlash className="h-3.5 w-3.5 text-slate-500" aria-hidden />}
                      <span className="text-slate-300">{feed.name}</span>
                      {feed.configured ? <span className="text-slate-500">key set</span> : <span className="text-slate-500">set <span className="font-mono">{feed.envVar}</span> · <a href={feed.signup} target="_blank" rel="noreferrer" className="text-brand-300 hover:text-brand-200">get a free key</a></span>}
                    </li>
                  ))}
                </ul>
              </HealthRow>
              <HealthRow name="Discord delivery" check={health.discord}>
                <Link href="/notifications" className="text-xs text-brand-300 hover:text-brand-200">Set up on Notifications</Link>
              </HealthRow>
              <HealthRow name="Data storage" check={health.dataDir}>
                <div className="text-xs text-slate-500">Incidents, notification and platform settings are kept here.</div>
              </HealthRow>
            </ul>
          </section>
        </div>
      ) : null}

      <div className="text-xs text-slate-500">Anyone who can open the dashboard can change these settings until user roles are added.</div>
    </PageFrame>
  );
}
