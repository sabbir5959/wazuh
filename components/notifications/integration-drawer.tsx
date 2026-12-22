"use client";

import { useEffect, useMemo, useState } from 'react';
import { ChevronDown, ExternalLink, Loader2, Send, Trash2, TriangleAlert, X } from 'lucide-react';
import { SaveButton, useDirty } from '@/components/soc/save-button';
import { confirmDialog } from '@/components/soc/confirm-dialog';
import {
  COOLDOWN_OPTIONS,
  INTEGRATION_KINDS,
  LEVEL_OPTIONS,
  PLACEHOLDERS,
  configSnippet,
  renderTemplate,
  sampleValues,
  validateTemplate,
  type IntegrationDef,
  type PublicConnection
} from '@/lib/wazuh/integration-catalog';
import { timeAgo } from '@/lib/wazuh/priority';
import type { DeliveryLogEntry } from '@/lib/wazuh/notification-settings';
import { FIELD, GHOST_BUTTON, ICONS, PRIMARY_BUTTON, StatusBadge, TONES, statusOf, type Server } from './integration-ui';
import { HelpTip } from '@/components/soc/help-tip';

export type EstimateRow = { level: number; groups: number; alerts: number };

type Form = {
  name: string;
  enabled: boolean;
  settings: Record<string, string>;
  minLevel: number;
  cooldownMinutes: number;
  ruleIds: string;
  groups: string;
  mutedRules: string;
  template: string;
};

const asForm = (connection: PublicConnection, isNew = false): Form => ({
  name: connection.name,
  // Adding a destination means you want it to deliver, so a new one starts switched on. It is only
  // saved that way once it has conditions — `payload` below makes sure of that.
  enabled: isNew || connection.enabled,
  // Saved credentials are never sent to the browser, so secret boxes start empty and an empty box
  // keeps what is stored.
  settings: { ...connection.settings },
  minLevel: connection.minLevel,
  cooldownMinutes: connection.cooldownMinutes,
  ruleIds: connection.ruleIds.join(', '),
  groups: connection.groups.join(', '),
  mutedRules: connection.mutedRules.join(', '),
  template: connection.template
});

const TEMPLATE_EXAMPLE: Record<'text' | 'json', string> = {
  text: '🚨 {{rule.description}}\nAgent {{agent.name}} · level {{rule.level}} ({{severity}}) · {{count}} alerts\nRule {{rule.id}} · from {{srcip}}\n{{link}}',
  json: '{\n  "title": "{{rule.description}}",\n  "host": "{{agent.name}}",\n  "severity": "{{severity}}",\n  "rule_id": "{{rule.id}}",\n  "count": {{count}},\n  "source_ip": "{{srcip}}",\n  "url": "{{link}}"\n}'
};

export function IntegrationDrawer({
  def,
  connection,
  isNew,
  server,
  canEdit,
  estimate,
  log,
  onClose,
  onSaved,
  onDeleted
}: {
  def: IntegrationDef;
  connection: PublicConnection;
  isNew: boolean;
  server: Server;
  canEdit: boolean;
  estimate: EstimateRow[] | null;
  log: DeliveryLogEntry[];
  onClose: () => void;
  onSaved: (id: string) => void;
  onDeleted: () => void;
}) {
  const [form, setForm] = useState<Form>(() => asForm(connection, isNew));
  const [cleared, setCleared] = useState<string[]>([]);
  const [busy, setBusy] = useState<'save' | 'test' | null>(null);
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);
  const [showConfig, setShowConfig] = useState(false);
  const [showTemplate, setShowTemplate] = useState(Boolean(connection.template));

  useEffect(() => { setForm(asForm(connection, isNew)); setCleared([]); setShowTemplate(Boolean(connection.template)); }, [connection, isNew]);

  // A connection being added always has something to save; an existing one only once it is edited.
  const saved = useMemo(() => asForm(connection, isNew), [connection, isNew]);
  const changed = useDirty(form, saved);
  const dirty = isNew || changed || cleared.length > 0;

  // Close on Escape, like the rest of the dashboard's overlays.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const Icon = ICONS[def.icon];
  const status = statusOf(def, connection, server);
  const blocked = status === 'blocked';
  const recent = useMemo(() => log.filter((entry) => entry.channel === connection.id).slice(0, 4), [log, connection.id]);
  const volume = estimate?.filter((row) => row.level <= form.minLevel).sort((a, b) => b.level - a.level)[0] ?? null;

  const ruleIds = form.ruleIds.split(/[\s,]+/).filter(Boolean);
  const groups = form.groups.split(/[\s,]+/).filter(Boolean);
  const hasConditions = ruleIds.length > 0 || groups.length > 0;
  const templateError = validateTemplate(form.template, def.template);
  const preview = useMemo(
    () => (form.template.trim() ? renderTemplate(form.template, sampleValues()) : ''),
    [form.template]
  );

  const payload = (extra: Record<string, unknown> = {}) => ({
    id: connection.id,
    type: def.id,
    name: form.name,
    enabled: form.enabled && hasConditions,
    settings: form.settings,
    clear: cleared,
    minLevel: form.minLevel,
    cooldownMinutes: form.cooldownMinutes,
    ruleIds: form.ruleIds,
    groups: form.groups,
    mutedRules: form.mutedRules,
    template: form.template,
    ...extra
  });

  const request = async (kind: 'save' | 'test', input: Record<string, unknown>) => {
    setBusy(kind);
    setMessage(null);
    try {
      const response = await fetch(kind === 'save' ? '/api/notifications' : '/api/notifications/test', {
        method: kind === 'test' ? 'POST' : isNew ? 'POST' : 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(input)
      });
      const result = await response.json().catch(() => null);
      if (!response.ok) throw new Error(result?.message || `Request failed (${response.status})`);
      if (kind === 'test') {
        setMessage({ tone: 'ok', text: `Test alert sent to ${form.name}. Check that it arrived.` });
      } else {
        setMessage({
          tone: 'ok',
          text: input.enabled
            ? `Saved. ${form.name} will receive the alerts you listed; new alerts are checked every minute.`
            : `Saved. ${form.name} is not receiving alerts.`
        });
        onSaved(String(result?.id ?? connection.id));
      }
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Request failed' });
    } finally {
      setBusy(null);
    }
  };

  const remove = async () => {
    const ok = await confirmDialog({
      title: `Remove ${form.name}?`,
      message: 'The credentials and conditions are deleted and nothing more is sent there. The delivery log keeps what was already sent.',
      confirmLabel: 'Remove connection',
      tone: 'danger'
    });
    if (!ok) return;
    setBusy('save');
    try {
      const response = await fetch(`/api/notifications?id=${encodeURIComponent(connection.id)}`, { method: 'DELETE' });
      const result = await response.json().catch(() => null);
      if (!response.ok) throw new Error(result?.message || `Request failed (${response.status})`);
      onDeleted();
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Could not remove it' });
    } finally {
      setBusy(null);
    }
  };

  const setField = (key: string, value: string) => setForm((current) => ({ ...current, settings: { ...current.settings, [key]: value } }));

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 p-0 backdrop-blur-sm sm:p-3 lg:p-6" onClick={onClose}>
      <div
        role="dialog"
        aria-label={`${def.name} connection`}
        onClick={(event) => event.stopPropagation()}
        className="flex h-full w-full max-w-[660px] flex-col overflow-hidden border border-white/10 bg-surface shadow-panel sm:rounded-lg"
      >
        <header className="flex items-start justify-between gap-4 border-b border-white/10 p-5">
          <div className="flex min-w-0 items-start gap-3">
            <span className={`rounded-md border p-2.5 ${TONES[def.tone]}`}><Icon className="h-5 w-5" /></span>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="flex items-center gap-2 text-base font-semibold text-white">
                  {isNew ? `New ${def.name} connection` : connection.name}
                  <HelpTip text={def.summary} />
                </h2>
                {isNew ? null : <StatusBadge status={status} label={blocked ? 'Needs SMTP' : undefined} />}
              </div>
              <p className="mt-0.5 text-xs text-slate-500">
                {def.name} · {INTEGRATION_KINDS[def.kind].label} · <code className="font-mono text-slate-400">{def.configName}</code>
              </p>
            </div>
          </div>
          <button type="button" onClick={onClose} aria-label="Close" className="rounded-md border border-white/10 bg-white/[0.03] p-2 text-slate-200 hover:bg-white/[0.06]">
            <X className="h-5 w-5" />
          </button>
        </header>

        <div className="min-h-0 flex-1 space-y-6 overflow-auto p-5">
          {blocked ? (
            <div className="rounded-md border border-yellow-500/30 bg-yellow-500/10 px-3 py-2.5 text-sm text-yellow-200">
              No mail server is set up on this dashboard yet. Set SMTP_HOST, SMTP_USER and SMTP_PASS on the server, then this connection can send.
            </div>
          ) : null}

          {/* Connection */}
          <section className="space-y-4">
            <h3 className="text-sm font-semibold text-white">Connection</h3>
            <label className="block text-sm text-slate-400">
              <span className="flex items-center gap-1.5">
                Name
                <HelpTip text={`What this destination is called on this page and in the delivery log. You can add as many ${def.name} connections as you need.`} />
              </span>
              <input
                value={form.name}
                disabled={!canEdit}
                onChange={(event) => setForm({ ...form, name: event.target.value })}
                placeholder={`e.g. ${def.name} — SOC channel`}
                className={FIELD}
              />
            </label>
            {def.fields.map((field) => {
              const secret = connection.secrets[field.key];
              const saved = secret?.configured && !cleared.includes(field.key);
              return (
                <label key={field.key} className="block text-sm text-slate-400">
                  <span className="flex flex-wrap items-center gap-1.5">
                    {field.label}
                    {field.required || field.kind === 'select' ? null : <span className="text-slate-600">(optional)</span>}
                    {saved ? <span className="text-slate-600">— saved, leave empty to keep it</span> : null}
                    {field.hint ? <HelpTip text={field.hint} /> : null}
                  </span>
                  {field.kind === 'select' ? (
                    <select
                      value={form.settings[field.key] ?? field.options?.[0]?.value ?? ''}
                      disabled={!canEdit}
                      onChange={(event) => setField(field.key, event.target.value)}
                      className={FIELD}
                    >
                      {field.options?.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
                    </select>
                  ) : (
                    <input
                      value={form.settings[field.key] ?? ''}
                      disabled={!canEdit}
                      type={field.kind === 'secret' ? 'password' : 'text'}
                      autoComplete="off"
                      onChange={(event) => setField(field.key, event.target.value)}
                      placeholder={saved ? secret.masked : field.placeholder}
                      className={`${FIELD}${field.kind === 'secret' ? ' font-mono' : ''}`}
                    />
                  )}
                </label>
              );
            })}
            {canEdit && !blocked ? (
              <div className="flex flex-wrap items-center gap-3">
                <button type="button" disabled={busy !== null} onClick={() => void request('test', payload())} className={GHOST_BUTTON}>
                  {busy === 'test' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />} Send a test alert
                </button>
                <a href={def.docs} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-sm text-brand-300 hover:text-brand-200">
                  Wazuh documentation <ExternalLink className="h-3.5 w-3.5" />
                </a>
              </div>
            ) : null}
          </section>

          {/* Conditions — nothing is sent until at least one is set */}
          <section className="space-y-4 border-t border-white/10 pt-5">
            <div>
              <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
                Which alerts go here
                <HelpTip text="Name the rules this destination should receive. Nothing else is ever sent, and with neither box filled in nothing is sent at all. Alerts are grouped by rule and agent, so a rule firing 150 times is one notification." />
              </h3>
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <label className="block text-sm text-slate-400">
                Rule IDs <span className="font-mono text-xs text-slate-600">&lt;rule_id&gt;</span>
                <input value={form.ruleIds} disabled={!canEdit} onChange={(event) => setForm({ ...form, ruleIds: event.target.value })} placeholder="e.g. 5710, 100514" className={FIELD} />
                <span className="mt-1 block text-xs text-slate-600">Exactly these Wazuh rules.</span>
              </label>
              <label className="block text-sm text-slate-400">
                Rule groups <span className="font-mono text-xs text-slate-600">&lt;group&gt;</span>
                <input value={form.groups} disabled={!canEdit} onChange={(event) => setForm({ ...form, groups: event.target.value })} placeholder="e.g. authentication_failed, web" className={FIELD} />
                <span className="mt-1 block text-xs text-slate-600">Every rule in these groups.</span>
              </label>
            </div>
            {!hasConditions ? (
              <div className="flex items-start gap-2 rounded-md border border-yellow-500/30 bg-yellow-500/10 px-3 py-2.5 text-sm text-yellow-200">
                <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0" />
                <span>Add at least one rule ID or rule group. Until then this connection sends nothing and cannot be switched on.</span>
              </div>
            ) : (
              <p className="text-xs text-slate-500">
                Sends {ruleIds.length ? `rule${ruleIds.length === 1 ? '' : 's'} ${ruleIds.join(', ')}` : ''}
                {ruleIds.length && groups.length ? ', plus ' : ''}
                {groups.length ? `everything in ${groups.join(', ')}` : ''} — at level {form.minLevel} and above, minus anything muted.
              </p>
            )}

            <div className="grid gap-4 sm:grid-cols-2">
              <label className="block text-sm text-slate-400">
                <span className="flex items-center gap-1.5">
                  Minimum alert level <span className="font-mono text-xs text-slate-600">&lt;level&gt;</span>
                  <HelpTip text="An extra cut by severity on top of the rules above. Leave it low unless you want only the worst of them." />
                </span>
                <select value={form.minLevel} disabled={!canEdit} onChange={(event) => setForm({ ...form, minLevel: Number(event.target.value) })} className={FIELD}>
                  {LEVEL_OPTIONS.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
                </select>
              </label>
              <label className="block text-sm text-slate-400">
                Repeat the same alert at most every
                <select value={form.cooldownMinutes} disabled={!canEdit} onChange={(event) => setForm({ ...form, cooldownMinutes: Number(event.target.value) })} className={FIELD}>
                  {COOLDOWN_OPTIONS.map((minutes) => (
                    <option key={minutes} value={minutes}>{minutes < 60 ? `${minutes} minutes` : `${minutes / 60} hour${minutes === 60 ? '' : 's'}`}</option>
                  ))}
                </select>
                <span className="mt-1 block text-xs text-slate-600">Alerts held back are counted in the next message.</span>
              </label>
              <label className="block text-sm text-slate-400 sm:col-span-2">
                <span className="flex items-center gap-1.5">
                  Never send these rule IDs <span className="text-slate-600">(optional)</span>
                  <HelpTip text="Wins over everything above — useful to drop one noisy rule out of a whole group." />
                </span>
                <input value={form.mutedRules} disabled={!canEdit} onChange={(event) => setForm({ ...form, mutedRules: event.target.value })} placeholder="e.g. 5108" className={FIELD} />
              </label>
            </div>
            {volume ? (
              <p className="text-sm text-slate-400">
                Across all rules, level {volume.level}+ produced about <span className="font-semibold text-white">{volume.groups}</span> notification{volume.groups === 1 ? '' : 's'} in the last 24 hours ({volume.alerts.toLocaleString()} alerts). Your conditions will send a part of that.
              </p>
            ) : null}
          </section>

          {/* Message format */}
          {def.template === 'none' ? null : (
            <section className="space-y-3 border-t border-white/10 pt-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
                    Message format
                    <HelpTip
                      text={showTemplate
                        ? def.template === 'json'
                          ? 'Your own JSON body. One alert group per request, so the shape is exactly what you write.'
                          : 'Your own layout. One alert group per message, written exactly as below.'
                        : `The ${def.name} layout this dashboard builds. Switch it off to write your own.`}
                    />
                  </h3>
                </div>
                <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-300">
                  <input
                    type="checkbox"
                    checked={showTemplate}
                    disabled={!canEdit}
                    onChange={(event) => {
                      setShowTemplate(event.target.checked);
                      if (!event.target.checked) setForm((current) => ({ ...current, template: '' }));
                      else if (!form.template.trim()) setForm((current) => ({ ...current, template: TEMPLATE_EXAMPLE[def.template === 'json' ? 'json' : 'text'] }));
                    }}
                    className="h-4 w-4 accent-brand-500"
                  />
                  Write my own
                </label>
              </div>

              {showTemplate ? (
                <>
                  <textarea
                    value={form.template}
                    disabled={!canEdit}
                    rows={def.template === 'json' ? 9 : 5}
                    spellCheck={false}
                    onChange={(event) => setForm({ ...form, template: event.target.value })}
                    className={`${FIELD} font-mono text-xs leading-5`}
                  />
                  {templateError ? (
                    <div className="rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">{templateError}</div>
                  ) : null}
                  <div>
                    <div className="text-xs font-medium text-slate-400">Preview, with a sample alert</div>
                    <pre className="mt-1 overflow-auto rounded-md border border-white/10 bg-slate-950/70 p-3 font-mono text-xs leading-5 text-slate-300">{preview || ' '}</pre>
                  </div>
                  <details className="text-xs text-slate-500">
                    <summary className="cursor-pointer text-brand-300 hover:text-brand-200">Placeholders you can use</summary>
                    <ul className="mt-2 grid gap-1 sm:grid-cols-2">
                      {PLACEHOLDERS.map((item) => (
                        <li key={item.key}>
                          <code className="font-mono text-slate-300">{`{{${item.key}}}`}</code> — {item.description}
                        </li>
                      ))}
                    </ul>
                  </details>
                </>
              ) : null}
            </section>
          )}

          {/* Recent deliveries for this connection */}
          {recent.length ? (
            <section className="space-y-2 border-t border-white/10 pt-5">
              <h3 className="text-sm font-semibold text-white">Recent deliveries</h3>
              <ul className="space-y-1.5 text-sm">
                {recent.map((entry, index) => (
                  <li key={`${entry.at}-${index}`} className="flex gap-2">
                    <span className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${entry.ok ? 'bg-emerald-400' : 'bg-red-400'}`} />
                    <span className="min-w-0">
                      <span className="text-slate-300">{entry.summary}</span>
                      {entry.error ? <span className="block text-xs text-red-300">{entry.error}</span> : null}
                      <span className="block text-xs text-slate-500">{entry.kind === 'test' ? 'Test · ' : ''}{timeAgo(entry.at)}</span>
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          ) : null}

          {/* The matching manager configuration, for setting Wazuh up the same way */}
          <section className="border-t border-white/10 pt-5">
            <button type="button" onClick={() => setShowConfig((value) => !value)} className="inline-flex items-center gap-1.5 text-sm text-brand-300 hover:text-brand-200">
              <ChevronDown className={`h-4 w-4 transition ${showConfig ? 'rotate-180' : ''}`} /> The same thing in ossec.conf
            </button>
            {showConfig ? (
              <div className="mt-3 space-y-2">
                <p className="text-xs text-slate-500">
                  This dashboard forwards the alerts itself, so the manager needs no change. Use this if you would rather have the Wazuh manager send them.
                </p>
                <pre className="overflow-auto rounded-md border border-white/10 bg-slate-950/70 p-3 font-mono text-xs leading-5 text-slate-300">
                  {configSnippet(def, {
                    settings: form.settings,
                    minLevel: form.minLevel,
                    cooldownMinutes: form.cooldownMinutes,
                    ruleIds,
                    groups,
                    mutedRules: []
                  })}
                </pre>
              </div>
            ) : null}
          </section>

          {connection.updatedAt ? (
            <p className="text-xs text-slate-500">Last changed by {connection.updatedBy ?? 'unknown'} {timeAgo(connection.updatedAt)}.</p>
          ) : null}
        </div>

        {canEdit ? (
          <footer className="space-y-3 border-t border-white/10 p-5">
            {message ? (
              <div className={`rounded-md border px-3 py-2 text-sm ${message.tone === 'error' ? 'border-red-500/30 bg-red-500/10 text-red-200' : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'}`}>
                {message.text}
              </div>
            ) : null}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0">
                <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-300" title={!hasConditions ? 'Add a rule ID or rule group first' : undefined}>
                  <input
                    type="checkbox"
                    checked={form.enabled && hasConditions}
                    disabled={blocked || !hasConditions}
                    onChange={(event) => setForm({ ...form, enabled: event.target.checked })}
                    className="h-4 w-4 accent-brand-500"
                  />
                  Send alerts here
                </label>
                {!blocked && hasConditions && !form.enabled ? (
                  <span className="mt-1 block text-xs text-yellow-200">Nothing is sent while this is off. Tick it, then save.</span>
                ) : null}
                {!hasConditions ? <span className="mt-1 block text-xs text-slate-500">Name a rule ID or rule group first.</span> : null}
              </div>
              <div className="flex items-center gap-2">
                {isNew ? null : (
                  <button type="button" disabled={busy !== null} onClick={() => void remove()} className="inline-flex items-center gap-1.5 rounded-md border border-white/10 px-3 py-2.5 text-sm text-slate-400 hover:bg-red-500/10 hover:text-red-200 disabled:opacity-50">
                    <Trash2 className="h-4 w-4" /> Remove
                  </button>
                )}
                <SaveButton
                  dirty={dirty}
                  busy={busy === 'save'}
                  disabled={busy !== null || blocked || Boolean(templateError)}
                  onClick={() => void request('save', payload())}
                  label={isNew ? 'Add connection' : 'Save'}
                />
              </div>
            </div>
          </footer>
        ) : (
          <footer className="border-t border-white/10 p-5 text-sm text-slate-500">Your role can read these settings but not change them.</footer>
        )}
      </div>
    </div>
  );
}
