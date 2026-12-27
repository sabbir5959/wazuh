"use client";

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, LabelList, Legend, Pie, PieChart,
  PolarAngleAxis, RadialBar, RadialBarChart, ResponsiveContainer, Tooltip, XAxis, YAxis
} from 'recharts';
import { AlertTriangle, ChevronDown, ChevronLeft, ChevronRight, ExternalLink, Loader2, Mail, Minus, Send, ShieldCheck, X } from 'lucide-react';

import { useMe } from '@/components/auth/session-context';
import { RecipientInput } from '@/components/reports/recipient-input';
import { EmptyState } from '@/components/soc/empty-state';
import { EventDetailDrawer } from '@/components/soc/event-detail-drawer';
import { PageFrame } from '@/components/soc/page-frame';
import { can } from '@/lib/auth/modules';
import { TimeControls, formatTimeTick, usePageTime } from '@/components/soc/live-controls';
import { useApi } from '@/components/soc/use-api';
import {
  CHART_COLORS, CHART_TOOLTIP_ITEM_STYLE, CHART_TOOLTIP_STYLE, OTHER_SERIES_COLOR,
  STATUS_COLORS, seriesPalette, useThemeMode
} from '@/lib/chart-theme';

type AttackRule = { id: string; description: string; count: number };
type AttackSlice = {
  id: string; label: string; short: string; blurb: string; unnamed: boolean;
  count: number; blocked: number; allowed: number; unrecorded: number;
  actions: Array<{ action: string; count: number }>;
  severity: { critical: number; high: number; medium: number; low: number };
  sources: Array<{ ip: string; count: number }>;
  targets: Array<{ ip: string; count: number }>;
  signatures: Array<{ name: string; count: number }>;
  rules: AttackRule[];
  countries: Array<{ name: string; count: number }>;
  firstSeen: string | null; lastSeen: string | null;
};
type Breakdown = {
  intervalLabel: string; total: number; typed: number; policyBlocked: number;
  slices: AttackSlice[];
  topActions: Array<{ action: string; count: number; blocked: boolean }>;
  topCountries: Array<{ name: string; count: number }>;
  topSources: Array<{ ip: string; count: number }>;
  attackers: number;
  severity: { critical: number; high: number; medium: number; low: number };
  trend: Array<Record<string, string | number>>;
  trendKeys: string[];
};
type Reporter = {
  device: string | null; product: string | null; agent: string | null;
  agentId: string | null; agentIp: string | null; manager: string | null; location: string | null;
};
type ThroughEvent = {
  id: string;
  at: string | null; kind: string; risk: number; signature: string;
  source: string | null; destination: string | null; action: string;
  level: number; severity: string | null;
  rule: { id: string; description: string } | null;
  port: string | null; country: string | null;
  reporter: Reporter;
  summary: string | null;
  raw: Record<string, unknown>;
};
type UnblockedPage = {
  total: number; reachable: number; page: number; pageSize: number; pages: number;
  sort: 'recent' | 'severity'; kind: string;
  kinds: Array<{ id: string; label: string; short: string; count: number }>;
  events: ThroughEvent[];
};
type UnblockedPayload = { status: string; message?: string; page: UnblockedPage | null };
type Payload = { status: string; message?: string; breakdown: Breakdown | null };

/** As many rows as one email carries; the server caps at the same number. */
const MAX_PICKED = 200;
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'] as const;
const NEUTRAL = '#64748b';

const fmt = (value: number) => value.toLocaleString();
const share = (value: number, total: number) => (total > 0 ? (value / total) * 100 : 0);

/** Palo Alto writes countries in their full UN spelling; the long form breaks any axis. */
const SHORTEN = [' Plurinational State Of', ' Islamic Republic Of', ' Bolivarian Republic Of', ' Democratic People S Republic Of', ' United Republic Of', ' Republic Of', ' Province Of China', ' Special Administrative Region', ' Federated States Of', ' Darussalam', ' Democratic Republic Of The'];
const tidyCountry = (name: string) => {
  for (const suffix of SHORTEN) if (name.endsWith(suffix)) return name.slice(0, -suffix.length);
  return name;
};

/** Reads a dotted path out of the raw alert, for the detail drawer's field list. */
function at(source: Record<string, unknown>, path: string): string | null {
  const value = path.split('.').reduce<any>((node, key) => (node == null ? node : node[key]), source);
  if (value == null || value === '') return null;
  return Array.isArray(value) ? value.join(', ') : String(value);
}

/** Everything the alert can tell an analyst, in the order they would want to read it. */
function drawerFields(event: ThroughEvent): Array<{ label: string; value: string }> {
  const raw = event.raw ?? {};
  const rows: Array<[string, string | null]> = [
    ['What happened', `${event.kind} \u2014 ${event.signature || 'no signature name'}`],
    ['Outcome', `${event.action} \u2014 the firewall logged this and let it reach the destination`],
    ['Detection', event.rule ? `${event.rule.id} - ${event.rule.description}` : null],
    ['Severity', `level ${event.level}${event.severity ? ` \u00b7 device says ${event.severity}` : ''}`],
    ['When', event.at ? new Date(event.at).toLocaleString() : null],
    ['Source', event.source],
    ['Source country', at(raw, 'data.source_location')],
    ['Destination', event.destination],
    ['Destination port', at(raw, 'data.destination_port') ?? at(raw, 'data.dstport')],
    ['Application', at(raw, 'data.application')],
    ['Direction', at(raw, 'data.direction')],
    ['Protocol', at(raw, 'data.ip_protocol') ?? at(raw, 'data.protocol')],
    ['Threat category', at(raw, 'data.threat_category')],
    ['Firewall rule', at(raw, 'data.rule_name')],
    ['URL', at(raw, 'data.url') ?? at(raw, 'data.url_filename')],
    // Where it was seen and how it got here. Without this the alert says what happened but not
    // which box to go and look at, which is where any next step starts.
    ['Seen by', [event.reporter.product, event.reporter.device && `"${event.reporter.device}"`].filter(Boolean).join(' ') || null],
    ['Carried in by', event.reporter.agent
      ? `Wazuh agent ${event.reporter.agent}${event.reporter.agentId ? ` (id ${event.reporter.agentId})` : ''}${event.reporter.agentIp ? ` at ${event.reporter.agentIp}` : ''}`
      : null],
    ['Log source', event.reporter.location],
    ['Wazuh manager', event.reporter.manager]
  ];
  return rows.filter((row): row is [string, string] => Boolean(row[1])).map(([label, value]) => ({ label, value }));
}

function Panel({ title, note, className = '', children }: { title: string; note?: string; className?: string; children: React.ReactNode }) {
  return (
    <section className={`min-w-0 rounded-lg border border-white/10 bg-surface/90 p-3 shadow-panel sm:p-4 ${className}`}>
      <h2 className="text-sm font-semibold text-white">{title}</h2>
      {note ? <p className="mt-0.5 text-xs text-slate-500">{note}</p> : null}
      <div className="mt-3">{children}</div>
    </section>
  );
}

/** A dial for one share. The track carries the remainder, so the whole is always visible. */
function Gauge({ percent, caption, detail }: { percent: number; caption: string; detail: string }) {
  return (
    <div className="relative h-40">
      <ResponsiveContainer width="100%" height="100%">
        <RadialBarChart data={[{ value: percent }]} startAngle={210} endAngle={-30} innerRadius="66%" outerRadius="100%" barSize={16}>
          <PolarAngleAxis type="number" domain={[0, 100]} angleAxisId={0} tick={false} />
          <RadialBar dataKey="value" angleAxisId={0} cornerRadius={8} fill={STATUS_COLORS.low} background={{ fill: 'rgb(var(--slate-500) / 0.15)' }} />
        </RadialBarChart>
      </ResponsiveContainer>
      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center pt-3">
        <span className="text-3xl font-semibold text-white">{percent.toFixed(0)}%</span>
        <span className="text-xs text-slate-500">{caption}</span>
      </div>
      <p className="absolute inset-x-0 bottom-0 text-center text-xs text-slate-500">{detail}</p>
    </div>
  );
}

/** A donut with its own legend beneath, so identity never rests on colour alone. */
function Donut({ data, total, centre }: { data: Array<{ name: string; full: string; value: number; color: string }>; total: number; centre: string }) {
  return (
    <>
      <div className="relative h-40">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Pie data={data} dataKey="value" nameKey="name" cx="50%" cy="50%" innerRadius="60%" outerRadius="92%" paddingAngle={2} stroke="none">
              {data.map((entry) => <Cell key={entry.name} fill={entry.color} />)}
            </Pie>
            <Tooltip contentStyle={CHART_TOOLTIP_STYLE} itemStyle={CHART_TOOLTIP_ITEM_STYLE} formatter={(value: number, name: string) => [`${fmt(value)}  (${share(value, total).toFixed(1)}%)`, name]} />
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-xl font-semibold text-white">{fmt(total)}</span>
          <span className="text-xs text-slate-500">{centre}</span>
        </div>
      </div>
      <div className="mt-2 space-y-1">
        {data.map((entry) => (
          <div key={entry.name} className="flex items-baseline gap-2 text-xs">
            <span className="h-2 w-2 shrink-0 rounded-sm" style={{ background: entry.color }} />
            <span className="min-w-0 flex-1 truncate text-slate-400" title={entry.full}>{entry.name}</span>
            <span className="shrink-0 tabular-nums text-slate-500">{share(entry.value, total).toFixed(0)}%</span>
          </div>
        ))}
      </div>
    </>
  );
}

/** A ranked bar chart with a real axis. Rows carry their own colour where it means something. */
function RankedChart({ rows, color, axisWidth = 108, unit = 'Attacks' }: { rows: Array<{ label: string; full: string; value: number; color?: string }>; color: string; axisWidth?: number; unit?: string }) {
  return (
    <div style={{ height: rows.length * 30 + 34 }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={rows} layout="vertical" margin={{ top: 0, right: 44, bottom: 0, left: 0 }} barCategoryGap="26%">
          <CartesianGrid stroke={CHART_COLORS.grid} horizontal={false} />
          <XAxis type="number" stroke={CHART_COLORS.axis} tick={{ fontSize: 11 }} tickLine={false} axisLine={false} allowDecimals={false} />
          <YAxis type="category" dataKey="label" stroke={CHART_COLORS.axis} tick={{ fontSize: 11 }} tickLine={false} axisLine={false} width={axisWidth} interval={0} />
          <Tooltip
            contentStyle={CHART_TOOLTIP_STYLE}
            cursor={{ fill: 'rgb(var(--slate-500) / 0.12)' }}
            formatter={(value: number) => [fmt(value), unit]}
            labelFormatter={(_label, payload) => payload?.[0]?.payload?.full ?? _label}
          />
          <Bar dataKey="value" radius={[0, 3, 3, 0]} maxBarSize={16}>
            {rows.map((row) => <Cell key={row.label} fill={row.color ?? color} />)}
            <LabelList dataKey="value" position="right" formatter={(value: number) => fmt(value)} style={{ fill: 'rgb(var(--slate-500))', fontSize: 11 }} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

/**
 * What happened, worded so it is true of the whole count. Most kinds have alerts whose source
 * logged no action at all -- 161 of the 163 cross-site scripting alerts, for one -- so "all
 * stopped" would be a claim about alerts nobody can speak for. Only the recorded part is ever
 * described, the meter beside it carries the unknown share, and anything that got through is
 * named first because that is the part worth acting on.
 */
function outcomeOf(slice: AttackSlice) {
  if (slice.allowed > 0) {
    return {
      icon: AlertTriangle,
      text: `${fmt(slice.allowed)} not blocked`,
      className: slice.blocked === 0 ? 'text-red-400' : 'text-amber-400'
    };
  }
  if (slice.blocked > 0) {
    return {
      icon: ShieldCheck,
      text: slice.unrecorded === 0 ? 'All blocked' : `${fmt(slice.blocked)} blocked`,
      className: 'text-emerald-400'
    };
  }
  return { icon: Minus, text: 'Not recorded', className: 'text-slate-500' };
}

function KindRow({ slice, widest, blockingAction, linkParams }: { slice: AttackSlice; widest: number; blockingAction: (action: string) => boolean; linkParams: Record<string, string> }) {
  const [open, setOpen] = useState(false);
  const query = (extra: Record<string, string>) => new URLSearchParams({ ...linkParams, ...extra }).toString();
  const outcome = outcomeOf(slice);
  const Icon = outcome.icon;

  return (
    <div className="border-b border-white/5 last:border-0">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-expanded={open}
        className="grid w-full grid-cols-[1rem_minmax(0,1fr)] items-center gap-3 px-3 py-2 text-left hover:bg-white/5 sm:grid-cols-[1rem_13rem_minmax(0,1fr)_10.5rem_minmax(0,12rem)] sm:px-4"
      >
        <ChevronDown className={`h-3.5 w-3.5 text-slate-500 transition-transform ${open ? 'rotate-0' : '-rotate-90'}`} />
        <span className="truncate text-sm text-slate-200">{slice.label}</span>

        <span className="hidden min-w-0 items-center gap-2 sm:flex">
          <span className="h-2 min-w-0 flex-1 rounded-sm bg-white/5">
            <span className="block h-2 rounded-sm" style={{ width: `${Math.max(share(slice.count, widest), 1.5)}%`, background: slice.unnamed ? NEUTRAL : CHART_COLORS.primary }} />
          </span>
          <span className="w-14 shrink-0 text-right text-sm tabular-nums text-white">{fmt(slice.count)}</span>
        </span>

        <span className="hidden items-center gap-2 sm:flex">
          <span className="flex h-2 w-10 shrink-0 items-center gap-0.5" aria-hidden>
            {slice.blocked > 0 ? <span className="h-2 rounded-sm" style={{ width: `${share(slice.blocked, slice.count)}%`, minWidth: 2, background: STATUS_COLORS.low }} /> : null}
            {slice.allowed > 0 ? <span className="h-2 rounded-sm" style={{ width: `${share(slice.allowed, slice.count)}%`, minWidth: 2, background: STATUS_COLORS.critical }} /> : null}
            {slice.unrecorded > 0 ? <span className="h-2 rounded-sm" style={{ width: `${share(slice.unrecorded, slice.count)}%`, minWidth: 2, background: NEUTRAL }} /> : null}
          </span>
          <span className={`inline-flex min-w-0 items-center gap-1 text-xs ${outcome.className}`} title={`${fmt(slice.blocked)} blocked · ${fmt(slice.allowed)} reached the target · ${fmt(slice.unrecorded)} no action recorded`}>
            <Icon className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">{outcome.text}</span>
          </span>
        </span>

        <span className="hidden min-w-0 flex-wrap gap-1 sm:flex">
          {slice.actions.length ? slice.actions.slice(0, 3).map((item) => (
            <span
              key={item.action}
              className={`shrink-0 rounded border px-1.5 py-0.5 text-[11px] ${blockingAction(item.action) ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300' : 'border-red-500/30 bg-red-500/10 text-red-300'}`}
              title={`${item.action}: ${fmt(item.count)}`}
            >
              {item.action} {fmt(item.count)}
            </span>
          )) : <span className="text-[11px] text-slate-600">no action logged</span>}
        </span>
      </button>

      {open ? (
        <div className="grid gap-4 bg-black/20 px-3 pb-3 pt-1 sm:grid-cols-3 sm:px-4 sm:pl-11">
          <div className="min-w-0">
            <div className="mb-1 text-xs text-slate-500">What fired</div>
            {slice.signatures.length ? slice.signatures.slice(0, 5).map((item) => (
              <div key={item.name} className="flex items-baseline justify-between gap-2 text-sm">
                <span className="min-w-0 truncate text-slate-300" title={item.name}>{item.name}</span>
                <span className="shrink-0 tabular-nums text-slate-500">{fmt(item.count)}</span>
              </div>
            )) : <div className="text-sm text-slate-500">Named by the rule, not a signature.</div>}
          </div>
          <div className="min-w-0">
            <div className="mb-1 text-xs text-slate-500">Where from</div>
            {slice.sources.length ? slice.sources.slice(0, 5).map((item) => (
              <div key={item.ip} className="flex items-baseline justify-between gap-2 text-sm">
                <Link href={`/alerts?${query({ sourceIp: item.ip })}`} className="min-w-0 truncate font-mono text-xs text-brand-300 hover:text-brand-200">{item.ip}</Link>
                <span className="shrink-0 tabular-nums text-slate-500">{fmt(item.count)}</span>
              </div>
            )) : <div className="text-sm text-slate-500">No address recorded.</div>}
          </div>
          <div className="min-w-0">
            <div className="mb-1 text-xs text-slate-500">Rules</div>
            {slice.rules.slice(0, 5).map((rule) => (
              <div key={rule.id} className="flex items-baseline justify-between gap-2 text-sm">
                <Link href={`/alerts?${query({ ruleId: rule.id })}`} className="min-w-0 truncate text-slate-300 hover:text-brand-200" title={rule.description}>
                  <span className="font-mono text-xs text-slate-500">{rule.id}</span> {rule.description}
                </Link>
                <span className="shrink-0 tabular-nums text-slate-500">{fmt(rule.count)}</span>
              </div>
            ))}
          </div>
        </div>
      ) : null}
    </div>
  );
}

type SentAs = { from: string; replyTo: string | null; mailbox: string; sender: { name: string; email: string } | null };
type EmailDraft = {
  total: number; selected: boolean; rows: number; pdfRows: number;
  to: string[]; cc: string[]; subject: string; text: string; webmailUrl: string; sentAs: SentAs;
};
type DraftPayload = { status: string; message?: string; smtp: { configured: boolean; from: string }; draft: EmailDraft };

const splitList = (value: string) => value.split(/[\s,;]+/).map((item) => item.trim()).filter(Boolean);
const emailField = 'mt-1 w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40';

/**
 * Sends the list as it is currently filtered. The draft and the attachment are both built on the
 * server from the same query the table used, so what arrives is what was on screen — not a second
 * search that may have moved on.
 */
function EmailListDialog({ query, ids, onClose, onSent }: { query: string; ids: string[]; onClose: () => void; onSent: (rows: number, to: number) => void }) {
  const [data, setData] = useState<DraftPayload | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [form, setForm] = useState({ to: '', cc: '', subject: '', message: '', csv: true, pdf: true });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // The ticked rows travel with the draft request, so the subject, the summary and the count in
  // the dialog are the ones the sender picked — not the whole page they were picked out of.
  const selection = ids.join(',');

  useEffect(() => {
    fetch(`/api/attacks/unblocked/email?${query}${selection ? `&ids=${encodeURIComponent(selection)}` : ''}`, { cache: 'no-store' })
      .then(async (response) => {
        const payload = await response.json();
        if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
        setData(payload);
        setForm((current) => ({ ...current, to: payload.draft.to.join(', '), cc: payload.draft.cc.join(', '), subject: payload.draft.subject, message: payload.draft.text }));
      })
      .catch((reason) => setLoadError(reason instanceof Error ? reason.message : 'Could not prepare the email'));
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [query, selection]); // eslint-disable-line react-hooks/exhaustive-deps

  const send = async () => {
    setBusy(true);
    setError(null);
    const to = splitList(form.to);
    try {
      const response = await fetch(`/api/attacks/unblocked/email?${query}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ to, cc: splitList(form.cc), subject: form.subject, message: form.message, csv: form.csv, pdf: form.pdf, ids })
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      onSent(Number(payload?.rows ?? 0), to.length + splitList(form.cc).length);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Could not send the email');
      setBusy(false);
    }
  };

  const smtp = data?.smtp.configured ?? false;

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/60 p-4 sm:p-8" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <div role="dialog" aria-modal="true" aria-labelledby="attack-email-title" className="w-full max-w-2xl rounded-lg border border-white/10 bg-surface shadow-panel">
        <div className="flex items-center justify-between border-b border-white/10 px-5 py-3">
          <h2 id="attack-email-title" className="inline-flex items-center gap-2 text-base font-semibold text-white"><Mail className="h-4 w-4 text-brand-300" />{ids.length ? `Email ${fmt(ids.length)} selected` : 'Email this list'}</h2>
          <button type="button" onClick={onClose} aria-label="Close" className="rounded p-1 text-slate-400 hover:bg-white/[0.06] hover:text-white"><X className="h-4 w-4" /></button>
        </div>

        <div className="space-y-4 px-5 py-4">
          {loadError ? <div className="text-sm text-red-300">{loadError}</div> : null}
          {!data && !loadError ? <div className="text-sm text-slate-400">Preparing the email&hellip;</div> : null}

          {data && !smtp ? (
            <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/[0.07] px-3 py-2 text-sm text-amber-100">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              <span>Sending from the dashboard is not set up yet (SMTP settings on the server). The message below is ready to paste into webmail.</span>
            </div>
          ) : null}

          {data ? (
            <>
              <div className="text-xs text-slate-500">
                {ids.length
                  ? <>{fmt(data.draft.total)} selected row{data.draft.total === 1 ? '' : 's'}, out of what this window holds</>
                  : <>{fmt(data.draft.total)} not blocked in this window</>}
                {smtp ? <> &middot; from <span className="text-slate-300">{data.draft.sentAs?.from ?? data.smtp.from}</span></> : null}
              </div>
              <label className="block text-sm text-slate-400">
                To
                <RecipientInput value={form.to} onChange={(to) => setForm((current) => ({ ...current, to }))} placeholder="Type a name or email&hellip;" className={emailField} />
              </label>
              <label className="block text-sm text-slate-400">
                CC
                <RecipientInput value={form.cc} onChange={(cc) => setForm((current) => ({ ...current, cc }))} placeholder="Type a name or email&hellip;" className={emailField} />
              </label>
              <label className="block text-sm text-slate-400">
                Subject
                <input value={form.subject} onChange={(event) => setForm({ ...form, subject: event.target.value })} maxLength={200} className={emailField} />
              </label>
              <label className="block text-sm text-slate-400">
                Message
                <textarea value={form.message} onChange={(event) => setForm({ ...form, message: event.target.value })} rows={10} maxLength={10000} className={`${emailField} font-mono text-xs leading-5`} />
              </label>
              {smtp ? (
                <div className="space-y-2">
                  <label className="flex items-start gap-2 text-sm text-slate-300">
                    <input type="checkbox" checked={form.pdf} onChange={(event) => setForm({ ...form, pdf: event.target.checked })} className="mt-0.5 h-4 w-4 accent-brand-500" />
                    <span>
                      Attach the detail as PDF
                      <span className="block text-xs text-slate-500">
                        {fmt(data.draft.pdfRows)} attack{data.draft.pdfRows === 1 ? '' : 's'} written out the way the drawer shows them &mdash; what happened in plain words, every field, what the raw line says and the raw line itself
                        {data.draft.pdfRows < data.draft.total ? `, the first ${fmt(data.draft.pdfRows)} of ${fmt(data.draft.total)}` : ''}
                      </span>
                    </span>
                  </label>
                  <label className="flex items-start gap-2 text-sm text-slate-300">
                    <input type="checkbox" checked={form.csv} onChange={(event) => setForm({ ...form, csv: event.target.checked })} className="mt-0.5 h-4 w-4 accent-brand-500" />
                    <span>
                      Attach {ids.length ? 'the selected rows' : 'the full list'} as CSV
                      <span className="block text-xs text-slate-500">{fmt(data.draft.rows)} row{data.draft.rows === 1 ? '' : 's'} to filter and sort &mdash; every field, the summary and the raw log line</span>
                    </span>
                  </label>
                </div>
              ) : null}
              {error ? <div className="text-sm text-red-300">{error}</div> : null}
            </>
          ) : null}
        </div>

        {data ? (
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/10 px-5 py-3">
            {data.draft.webmailUrl ? (
              <a href={data.draft.webmailUrl} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1.5 rounded-md border border-white/10 px-3 py-1.5 text-xs text-slate-300 hover:border-brand-500/40 hover:text-brand-200">
                <ExternalLink className="h-3.5 w-3.5" />Open webmail
              </a>
            ) : <span />}
            {smtp ? (
              <button type="button" onClick={() => void send()} disabled={busy || !splitList(form.to).length || !form.subject.trim() || !form.message.trim()} className="inline-flex items-center gap-2 rounded-md bg-brand-500 px-4 py-2 text-sm font-medium text-[#04141b] hover:bg-brand-600 disabled:opacity-50">
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}Send email
              </button>
            ) : null}
          </div>
        ) : null}
      </div>
    </div>
  );
}

/** Everything the appliance logged and let through, a page at a time. The list to work from. */
function NotBlocked({
  timeQuery,
  tick,
  linkParams,
  onOpen
}: {
  /** Null until the page has read its window out of the URL; the list waits rather than guessing. */
  timeQuery: string | null;
  tick: number;
  linkParams: Record<string, string>;
  onOpen: (event: ThroughEvent) => void;
}) {
  const [page, setPage] = useState(1);
  const [kind, setKind] = useState('all');
  const [sort, setSort] = useState<'recent' | 'severity'>('recent');
  const [emailing, setEmailing] = useState(false);
  const [sent, setSent] = useState<string | null>(null);
  // Ticked rows, by the indexer's document id, so a selection survives paging: pick three here,
  // two on page 4, and all five go in the one email.
  const [picked, setPicked] = useState<string[]>([]);
  // Sending mail goes out under the organisation's mailbox, which is a reports right. A role
  // without it would only be refused by the API, so it is never offered the button.
  const { me } = useMe();
  const canEmail = Boolean(me && can(me.permissions, 'reports', 'edit'));

  // A new filter, order or window starts again at the first page: page 7 of the old list is not
  // page 7 of the new one, and landing on an empty page looks like an empty result.
  useEffect(() => { setPage(1); }, [kind, sort, timeQuery]);
  // A different filter or window is a different list: ids ticked in the old one would either miss
  // or, worse, email rows nobody can still see on screen.
  useEffect(() => { setPicked([]); }, [kind, timeQuery]);

  const url = timeQuery
    ? `/api/attacks/unblocked?${timeQuery}&page=${page}&pageSize=8&sort=${sort}${kind === 'all' ? '' : `&kind=${encodeURIComponent(kind)}`}`
    : null;
  const { data, initialLoading, error } = useApi<UnblockedPayload>(url, tick);
  const list = data?.page ?? null;

  if (initialLoading) {
    return <Panel title="Reached your servers &mdash; not blocked"><p className="py-6 text-center text-sm text-slate-500">Loading&hellip;</p></Panel>;
  }
  if (error || (data && data.status === 'error')) {
    return <Panel title="Reached your servers &mdash; not blocked"><p className="py-6 text-center text-sm text-red-300">{error ?? data?.message ?? 'Could not read the list.'}</p></Panel>;
  }
  if (!list || list.total === 0) {
    return (
      <section className="rounded-lg border border-emerald-500/25 bg-emerald-500/[0.04] p-4 shadow-panel">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-white"><ShieldCheck className="h-4 w-4 text-emerald-400" />Nothing got through</h2>
        <p className="mt-1 text-xs text-slate-400">Every attack in this window carries an action that stopped it. Nothing here needs chasing.</p>
      </section>
    );
  }

  const first = (list.page - 1) * list.pageSize + 1;
  const last = Math.min(list.page * list.pageSize, list.total);
  const select = 'rounded-md border border-white/10 bg-slate-950/60 px-2 py-1 text-xs text-slate-200 outline-none focus:border-brand-500/60';
  const chosen = new Set(picked);
  const pageIds = list.events.map((event) => event.id);
  const allOnPage = pageIds.length > 0 && pageIds.every((id) => chosen.has(id));
  const full = picked.length >= MAX_PICKED;
  const toggle = (id: string) => setPicked((current) =>
    current.includes(id) ? current.filter((item) => item !== id) : current.length >= MAX_PICKED ? current : [...current, id]);
  const togglePage = () => setPicked((current) => allOnPage
    ? current.filter((id) => !pageIds.includes(id))
    : [...current, ...pageIds.filter((id) => !current.includes(id))].slice(0, MAX_PICKED));
  const tickBox = 'h-3.5 w-3.5 shrink-0 cursor-pointer accent-brand-500 disabled:cursor-not-allowed disabled:opacity-40';

  return (
    <section className="overflow-hidden rounded-lg border border-amber-500/25 bg-amber-500/[0.03] shadow-panel">
      <div className="border-b border-white/5 px-3 py-2.5 sm:px-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-sm font-semibold text-white">
            Reached your servers &mdash; not blocked <span className="ml-1 font-normal tabular-nums text-amber-300">{fmt(list.total)}</span>
            {picked.length ? <span className="ml-2 font-normal text-xs text-brand-300">{fmt(picked.length)} selected</span> : null}
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            <select aria-label="Kind of attack" value={kind} onChange={(event) => setKind(event.target.value)} className={select}>
              <option value="all">All kinds ({fmt(list.total)})</option>
              {list.kinds.map((item) => <option key={item.id} value={item.id}>{item.short} ({fmt(item.count)})</option>)}
            </select>
            <select aria-label="Order" value={sort} onChange={(event) => setSort(event.target.value === 'severity' ? 'severity' : 'recent')} className={select}>
              <option value="recent">Newest first</option>
              <option value="severity">Worst first</option>
            </select>
            {picked.length ? (
              <button type="button" onClick={() => setPicked([])} className="rounded-md border border-white/10 px-2 py-1 text-xs text-slate-400 transition hover:border-white/20 hover:text-slate-200">
                Clear selection
              </button>
            ) : null}
            {canEmail ? (
              <button
                type="button"
                onClick={() => { setSent(null); setEmailing(true); }}
                title={picked.length ? `Email only the ${fmt(picked.length)} row${picked.length === 1 ? '' : 's'} you ticked` : 'Email this list, as it is filtered right now'}
                className="inline-flex items-center gap-1.5 rounded-md border border-white/10 px-2 py-1 text-xs text-slate-300 transition hover:border-brand-500/40 hover:text-brand-200"
              >
                <Mail className="h-3.5 w-3.5" />{picked.length ? `Email ${fmt(picked.length)} selected` : 'Email this list'}
              </button>
            ) : null}
          </div>
        </div>
        <p className="mt-1 text-xs text-slate-500">
          The appliance logged each of these and let it through. Open a row for the whole alert, the raw line and what it means.
          {canEmail ? ' Tick the rows you want and the email carries only those; tick none and it carries the whole filtered list.' : ''}
        </p>
        {full ? <p className="mt-1 text-xs text-amber-300">That is {fmt(MAX_PICKED)} rows, as many as one email takes. Send these, or clear the selection to mail the whole list instead.</p> : null}
        {sent ? <p className="mt-1 text-xs text-emerald-300">{sent}</p> : null}
      </div>

      <div className="hidden grid-cols-[1.25rem_8.5rem_6.5rem_minmax(0,1fr)_minmax(0,16rem)_minmax(0,10rem)_5rem] gap-3 border-b border-white/5 px-4 py-1.5 text-[11px] uppercase tracking-wide text-slate-600 lg:grid">
        <span className="flex items-center">
          <input
            type="checkbox"
            className={tickBox}
            checked={allOnPage}
            onChange={togglePage}
            aria-label={allOnPage ? 'Unselect this page' : 'Select this page'}
            title={allOnPage ? 'Unselect the rows on this page' : 'Select the rows on this page'}
          />
        </span>
        <span>When</span><span>Kind</span><span>What it was</span><span>From &rarr; what it reached</span><span>Reported by</span><span>Action</span>
      </div>

      {list.events.map((event, index) => {
        const seenBy = event.reporter.device ?? event.reporter.agent;
        const isPicked = chosen.has(event.id);
        return (
          <div
            key={event.id || `${event.at}-${event.signature}-${index}`}
            role="button"
            tabIndex={0}
            onClick={() => onOpen(event)}
            onKeyDown={(keyEvent) => { if (keyEvent.key === 'Enter' || keyEvent.key === ' ') { keyEvent.preventDefault(); onOpen(event); } }}
            title={event.summary ?? 'Open the full alert'}
            className={`cursor-pointer border-b border-white/5 px-3 py-1.5 last:border-0 hover:bg-white/5 sm:px-4 ${isPicked ? 'bg-brand-500/[0.08]' : ''}`}
          >
            <div className="grid grid-cols-1 gap-x-3 gap-y-0.5 text-sm lg:grid-cols-[1.25rem_8.5rem_6.5rem_minmax(0,1fr)_minmax(0,16rem)_minmax(0,10rem)_5rem]">
              {/* The tick box sits inside the row but not in its click: ticking must never open
                  the drawer, and opening the drawer must never change the selection. */}
              <span className="flex items-center" onClick={(click) => click.stopPropagation()}>
                <input
                  type="checkbox"
                  className={tickBox}
                  checked={isPicked}
                  disabled={!isPicked && full}
                  onChange={() => toggle(event.id)}
                  onClick={(click) => click.stopPropagation()}
                  aria-label={`Select the ${event.kind.toLowerCase()} attack from ${event.source ?? 'an unknown address'}`}
                  title={!isPicked && full ? `Already ${fmt(MAX_PICKED)} rows selected` : 'Include this row in the email'}
                />
              </span>
              <span className="shrink-0 text-xs text-slate-500">{event.at ? new Date(event.at).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '\u2014'}</span>
              <span className="truncate text-xs text-slate-400" title={event.kind}>{event.kind}</span>
              <span className="min-w-0 truncate text-slate-200" title={event.signature}>{event.signature || event.rule?.description || '\u2014'}</span>
              <span className="min-w-0 truncate font-mono text-xs text-slate-500">
                {event.source ? (
                  <Link href={`/alerts?${new URLSearchParams({ ...linkParams, sourceIp: event.source })}`} onClick={(click) => click.stopPropagation()} className="text-brand-300 hover:text-brand-200" title={`Everything this address did${event.country ? ` \u00b7 ${event.country}` : ''}`}>{event.source}</Link>
                ) : '\u2014'}
                <span className="text-slate-600"> &rarr; </span>
                {event.destination ? (
                  <Link href={`/alerts?${new URLSearchParams({ ...linkParams, destinationIp: event.destination })}`} onClick={(click) => click.stopPropagation()} className="text-brand-300 hover:text-brand-200" title="Everything aimed at this destination">{event.destination}{event.port ? `:${event.port}` : ''}</Link>
                ) : '\u2014'}
              </span>
              {/* Which box saw it. Without this an alert from the WAF and one from a VM look the
                  same, and they are not the same thing to go and act on. */}
              <span className="min-w-0 truncate text-xs text-slate-400" title={[event.reporter.product, event.reporter.device, event.reporter.agent && `via agent ${event.reporter.agent}`, event.reporter.location].filter(Boolean).join(' \u00b7 ')}>
                {seenBy ?? '\u2014'}
                {event.reporter.product ? <span className="ml-1 text-slate-600">{event.reporter.product}</span> : null}
              </span>
              <span className="shrink-0">
                <span className="rounded border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 text-[11px] text-red-300">{event.action || 'logged'}</span>
              </span>
            </div>
          </div>
        );
      })}

      {emailing ? (
        <EmailListDialog
          query={`${timeQuery ?? ''}&sort=${sort}${kind === 'all' ? '' : `&kind=${encodeURIComponent(kind)}`}`}
          ids={picked}
          onClose={() => setEmailing(false)}
          onSent={(rows, to) => {
            setEmailing(false);
            setPicked([]);
            setSent(`Sent to ${fmt(to)} recipient${to === 1 ? '' : 's'}${rows ? ` with ${fmt(rows)} attack${rows === 1 ? '' : 's'} attached` : ''}.`);
          }}
        />
      ) : null}

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/5 px-3 py-2.5 text-xs text-slate-500 sm:px-4">
        <span>
          Showing <span className="tabular-nums text-slate-300">{fmt(first)}&ndash;{fmt(last)}</span> of <span className="tabular-nums text-slate-300">{fmt(list.total)}</span>
          {list.reachable < list.total ? <span className="ml-1 text-amber-300/80">&middot; only the first {fmt(list.reachable)} can be paged through; narrow the window for the rest</span> : null}
        </span>
        <span className="flex items-center gap-1.5">
          <button type="button" onClick={() => setPage((value) => Math.max(1, value - 1))} disabled={list.page <= 1} className="inline-flex items-center gap-1 rounded-md border border-white/10 px-2 py-1 text-slate-300 transition hover:border-brand-500/40 hover:text-brand-200 disabled:opacity-40 disabled:hover:border-white/10 disabled:hover:text-slate-300">
            <ChevronLeft className="h-3.5 w-3.5" />Previous
          </button>
          <span className="px-1 tabular-nums">Page {fmt(list.page)} of {fmt(list.pages)}</span>
          <button type="button" onClick={() => setPage((value) => value + 1)} disabled={list.page >= list.pages} className="inline-flex items-center gap-1 rounded-md border border-white/10 px-2 py-1 text-slate-300 transition hover:border-brand-500/40 hover:text-brand-200 disabled:opacity-40 disabled:hover:border-white/10 disabled:hover:text-slate-300">
            Next<ChevronRight className="h-3.5 w-3.5" />
          </button>
        </span>
      </div>
    </section>
  );
}

export function AttacksPage() {
  const time = usePageTime();
  const [selected, setSelected] = useState<ThroughEvent | null>(null);
  const { data, initialLoading, loading, error } = useApi<Payload>(time.timeQuery ? `/api/attacks?${time.timeQuery}` : null, time.tick);
  const mode = useThemeMode();
  const palette = useMemo(() => seriesPalette(mode), [mode]);

  const breakdown = data?.breakdown ?? null;
  const spanMs = time.bounds ? time.bounds.to.getTime() - time.bounds.from.getTime() : 864e5;
  const slices = breakdown?.slices ?? [];

  const totals = useMemo(() => ({
    blocked: slices.reduce((sum, slice) => sum + slice.blocked, 0),
    allowed: slices.reduce((sum, slice) => sum + slice.allowed, 0),
    widest: slices.reduce((most, slice) => Math.max(most, slice.count), 0)
  }), [slices]);

  // Hues mean identity, so only named kinds get one: the catch-all is an absence of identity and
  // always wears the neutral, or its 4,184 untyped blocks would take the first hue and most of
  // the ring. The tail folds into one slice, because a categorical palette is never cycled.
  const mix = useMemo(() => {
    const named = slices.filter((slice) => !slice.unnamed);
    const top = named.slice(0, 6).map((slice, index) => ({ name: slice.short, full: slice.label, value: slice.count, color: palette[index % palette.length] }));
    const tail = named.slice(6).reduce((sum, slice) => sum + slice.count, 0);
    return [
      ...top,
      ...(tail > 0 ? [{ name: `${named.length - top.length} smaller kinds`, full: `${named.length - top.length} smaller kinds`, value: tail, color: OTHER_SERIES_COLOR }] : []),
      ...slices.filter((slice) => slice.unnamed).map((slice) => ({ name: slice.short, full: slice.label, value: slice.count, color: NEUTRAL }))
    ];
  }, [slices, palette]);

  const severityMix = useMemo(
    () => (breakdown ? SEVERITY_ORDER : [])
      .filter((key) => (breakdown?.severity[key] ?? 0) > 0)
      .map((key) => ({ name: key[0].toUpperCase() + key.slice(1), full: `${key} severity`, value: breakdown!.severity[key], color: STATUS_COLORS[key] })),
    [breakdown]
  );

  const blockingAction = useMemo(() => {
    const map = new Map((breakdown?.topActions ?? []).map((item) => [item.action, item.blocked]));
    return (action: string) => map.get(action) ?? false;
  }, [breakdown]);

  const labelOf = useMemo(() => {
    const map = new Map(slices.map((slice) => [slice.id, slice.short]));
    return (id: string) => map.get(id) ?? id;
  }, [slices]);

  const decided = totals.blocked + totals.allowed;
  const severityTotal = breakdown ? SEVERITY_ORDER.reduce((sum, key) => sum + breakdown.severity[key], 0) : 0;

  return (
    <PageFrame
      eyebrow="Security Detection"
      title="Attack Types"
      help="What was actually attempted, by kind, and what the firewall or WAF did about each one. Every alert is typed from the strongest signal it carries, and the kinds are mutually exclusive, so the parts always sum to the total. Palo Alto rule 64508, a reputation deny that names no attack class, is excluded and reported as volume at the foot of the page."
      actions={<TimeControls time={time} refreshing={loading && !initialLoading} />}
    >
      {error ? (
        <EmptyState title="Could not break the alerts down" description={error} />
      ) : initialLoading || !breakdown ? (
        <p className="text-sm text-slate-400">{data?.message ?? 'Classifying this window\u2019s alerts…'}</p>
      ) : slices.length === 0 ? (
        <EmptyState title="No typed attacks in this window" description={`None of ${fmt(breakdown.total)} alerts carried a signature, violation class, attack group or vendor category.`} />
      ) : (
        <div className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Panel title="Stopped" note="Of the attacks whose action was recorded">
              {decided > 0 ? (
                <Gauge
                  percent={share(totals.blocked, decided)}
                  caption="blocked"
                  detail={`${fmt(totals.blocked)} blocked \u00b7 ${fmt(totals.allowed)} reached your servers`}
                />
              ) : (
                <p className="py-10 text-center text-sm text-slate-500">No action recorded on these alerts.</p>
              )}
            </Panel>

            <Panel title="Attack mix" note="Share of every typed attack">
              <Donut data={mix} total={breakdown.typed} centre="attacks" />
            </Panel>

            <Panel title="Severity" note="Wazuh rule level">
              {severityMix.length ? (
                <Donut data={severityMix} total={severityTotal} centre="rated" />
              ) : (
                <p className="py-10 text-center text-sm text-slate-500">No severity recorded.</p>
              )}
            </Panel>

            <Panel title="In this window">
              <dl className="divide-y divide-white/5">
                {[
                  { label: 'Attacks', value: fmt(breakdown.typed), note: `of ${fmt(breakdown.total)} alerts` },
                  { label: 'Attacking addresses', value: fmt(breakdown.attackers), note: `${slices.length} kinds of attack` },
                  { label: 'Reached your servers', value: fmt(totals.allowed), note: totals.allowed > 0 ? 'not blocked \u2014 review these' : 'everything was blocked' }
                ].map((item) => (
                  <div key={item.label} className="flex items-baseline justify-between gap-3 py-2.5 first:pt-0 last:pb-0">
                    <dt className="min-w-0">
                      <span className="block text-sm text-slate-400">{item.label}</span>
                      {item.note ? <span className="block truncate text-xs text-slate-600">{item.note}</span> : null}
                    </dt>
                    <dd className={`shrink-0 text-2xl font-semibold tabular-nums ${item.label === 'Reached your servers' && totals.allowed > 0 ? 'text-red-400' : 'text-white'}`}>{item.value}</dd>
                  </div>
                ))}
              </dl>
            </Panel>
          </div>

          <NotBlocked timeQuery={time.timeQuery} tick={time.tick} linkParams={time.linkParams} onOpen={setSelected} />

          <Panel title="When it happened" note={`The ${breakdown.trendKeys.length} most common named kinds, per ${breakdown.intervalLabel}`}>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={breakdown.trend} margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
                  <CartesianGrid stroke={CHART_COLORS.grid} vertical={false} />
                  <XAxis dataKey="time" tickFormatter={(value) => formatTimeTick(value, spanMs)} stroke={CHART_COLORS.axis} tick={{ fontSize: 11 }} tickLine={false} axisLine={false} minTickGap={28} />
                  <YAxis stroke={CHART_COLORS.axis} tick={{ fontSize: 11 }} tickLine={false} axisLine={false} width={40} allowDecimals={false} />
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} cursor={{ stroke: CHART_COLORS.cursor }} labelFormatter={(value) => new Date(value).toLocaleString()} formatter={(value: number, name: string) => [fmt(value), labelOf(name)]} />
                  <Legend formatter={(value: string) => <span className="text-xs text-slate-400">{labelOf(value)}</span>} iconType="square" iconSize={9} />
                  {breakdown.trendKeys.map((key, index) => (
                    <Area key={key} type="monotone" dataKey={key} stackId="attacks" stroke={palette[index % palette.length]} strokeWidth={2} fill={palette[index % palette.length]} fillOpacity={0.3} />
                  ))}
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </Panel>

          <div className="grid gap-4 xl:grid-cols-3">
            <Panel title="Action taken" note="What the firewall or WAF did, in its own wording">
              {breakdown.topActions.length ? (
                <>
                  <RankedChart
                    color={NEUTRAL}
                    axisWidth={96}
                    rows={breakdown.topActions.map((item) => ({
                      label: item.action,
                      full: `${item.action} \u2014 ${item.blocked ? 'stops the traffic' : 'logs it and lets it through'}`,
                      value: item.count,
                      color: item.blocked ? STATUS_COLORS.low : STATUS_COLORS.critical
                    }))}
                  />
                  <p className="mt-2 text-xs text-slate-500">
                    <span className="mr-1 inline-block h-2 w-2 rounded-sm align-middle" style={{ background: STATUS_COLORS.low }} />stops it
                    <span className="ml-3 mr-1 inline-block h-2 w-2 rounded-sm align-middle" style={{ background: STATUS_COLORS.critical }} />lets it through
                  </p>
                </>
              ) : (
                <p className="text-sm text-slate-500">These alerts record no action.</p>
              )}
            </Panel>

            <Panel title="Where from" note="Source country of every typed attack">
              {breakdown.topCountries.length ? (
                <RankedChart color={CHART_COLORS.primary} rows={breakdown.topCountries.map((item) => ({ label: tidyCountry(item.name), full: item.name, value: item.count }))} />
              ) : (
                <p className="text-sm text-slate-500">No source country recorded.</p>
              )}
            </Panel>

            <Panel title="Busiest attackers" note="Single addresses, all kinds together">
              {breakdown.topSources.length ? (
                <RankedChart color={CHART_COLORS.primarySoft} axisWidth={112} rows={breakdown.topSources.slice(0, 8).map((item) => ({ label: item.ip, full: item.ip, value: item.count }))} />
              ) : (
                <p className="text-sm text-slate-500">No source address recorded.</p>
              )}
            </Panel>
          </div>

          <section className="overflow-hidden rounded-lg border border-white/10 bg-surface/90 shadow-panel">
            <div className="border-b border-white/5 px-3 py-2.5 sm:px-4">
              <h2 className="text-sm font-semibold text-white">Every kind, and what was done about it</h2>
              <p className="mt-0.5 text-xs text-slate-500">Open a row for the signatures, addresses and rules behind it</p>
            </div>
            <div className="hidden grid-cols-[1rem_13rem_minmax(0,1fr)_10.5rem_minmax(0,12rem)] gap-3 border-b border-white/5 px-4 py-1.5 text-[11px] uppercase tracking-wide text-slate-600 sm:grid">
              <span />
              <span>Kind</span>
              <span>Attacks</span>
              <span>Outcome</span>
              <span>Action taken</span>
            </div>
            {slices.map((slice) => (
              <KindRow key={slice.id} slice={slice} widest={totals.widest} blockingAction={blockingAction} linkParams={time.linkParams} />
            ))}
            <p className="border-t border-white/5 px-3 py-2.5 text-xs text-slate-500 sm:px-4">
              Not counted above: <span className="text-slate-400">{fmt(breakdown.policyBlocked)}</span> reputation and policy denies, which name no attack class.
            </p>
          </section>
        </div>
      )}

      <EventDetailDrawer
        open={selected !== null}
        title={selected ? `${selected.kind} \u2014 ${selected.signature || 'alert'}` : 'Alert'}
        fields={selected ? drawerFields(selected) : []}
        rawEvent={selected?.raw ?? null}
        onClose={() => setSelected(null)}
      />
    </PageFrame>
  );
}
