"use client";

import { useState } from 'react';
import { CheckCircle2, X } from 'lucide-react';
import { STATUS_LABELS, incidentProgress, type Incident, type IncidentStatus } from '@/lib/wazuh/incident-types';
import { ENTITY_TYPES, parseEntity, type Entity, type EntityType } from '@/lib/wazuh/investigation-entities';
import { SEVERITY_LABELS, severityLabelTitle } from '@/lib/wazuh/severity';
import type { SeverityLabel } from '@/lib/wazuh/types';

export const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';
export const FIELD = 'w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-brand-500/40';
export const PRIMARY_BUTTON = 'inline-flex items-center justify-center gap-2 rounded-md border border-brand-500/40 bg-brand-500/15 px-3 py-2 text-sm font-medium text-brand-200 hover:bg-brand-500/25 disabled:cursor-not-allowed disabled:opacity-50';
export const SECONDARY_BUTTON = 'inline-flex items-center justify-center gap-2 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.06] disabled:cursor-not-allowed disabled:opacity-50';

const ENTITY_KEYS = Object.keys(ENTITY_TYPES) as EntityType[];

const SEVERITY_BADGE: Record<SeverityLabel, string> = {
  critical: 'border-red-500/30 bg-red-500/10 text-red-300',
  high: 'border-orange-500/30 bg-orange-500/10 text-orange-300',
  medium: 'border-yellow-500/30 bg-yellow-500/10 text-yellow-300',
  low: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
};

const STATUS_BADGE: Record<IncidentStatus, string> = {
  open: 'border-red-500/30 bg-red-500/10 text-red-300',
  investigating: 'border-brand-500/30 bg-brand-500/10 text-brand-200',
  contained: 'border-yellow-500/30 bg-yellow-500/10 text-yellow-300',
  resolved: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  false_positive: 'border-white/15 bg-white/[0.04] text-slate-300'
};

export function SeverityBadge({ severity }: { severity: SeverityLabel }) {
  return <span className={`inline-flex shrink-0 rounded border px-2 py-0.5 text-sm font-medium ${SEVERITY_BADGE[severity]}`}>{severityLabelTitle(severity)}</span>;
}

export function StatusBadge({ status }: { status: IncidentStatus }) {
  return <span className={`inline-flex shrink-0 rounded border px-2 py-0.5 text-sm font-medium ${STATUS_BADGE[status]}`}>{STATUS_LABELS[status]}</span>;
}

/** Bar colour follows the status, so the row reads the same way the badge does. */
const PROGRESS_FILL: Record<IncidentStatus, string> = {
  open: 'bg-red-400',
  investigating: 'bg-brand-400',
  contained: 'bg-yellow-400',
  resolved: 'bg-emerald-400',
  false_positive: 'bg-slate-400'
};

/**
 * How far along one incident is, as a line that fills. An open incident never fills completely, even
 * with every step ticked — closing it is what finishes it, and the bar should not say otherwise.
 */
export function ProgressBar({ incident, className = '' }: { incident: Pick<Incident, 'status' | 'tasks'>; className?: string }) {
  const progress = incidentProgress(incident);
  return (
    <div className={className}>
      <div
        className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]"
        role="progressbar"
        aria-valuenow={progress.percent}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-label={`Progress: ${progress.label}`}
        title={progress.basis === 'checklist' ? `${progress.label} done` : `No checklist — this is the ${progress.label.toLowerCase()} stage`}
      >
        <div className={`h-full rounded-full transition-[width] ${PROGRESS_FILL[incident.status]}`} style={{ width: `${Math.max(progress.percent, 2)}%` }} />
      </div>
      <div className="mt-1 flex items-center gap-1.5 text-[11px] text-slate-500">
        {progress.complete ? <CheckCircle2 className="h-3 w-3 text-emerald-400" /> : null}
        <span>{progress.label}</span>
        {/* An incident with no steps cannot be measured, and saying so beats a number nobody can trust. */}
        {progress.basis === 'stage' && !progress.complete ? <span className="text-slate-600">· no checklist</span> : null}
      </div>
    </div>
  );
}

export function ErrorBanner({ message }: { message: string }) {
  return <div role="alert" className="rounded-md border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-300">{message}</div>;
}

export function SeveritySelect({ value, onChange, disabled, id }: { value: SeverityLabel; onChange: (value: SeverityLabel) => void; disabled?: boolean; id?: string }) {
  return (
    <select id={id} value={value} disabled={disabled} onChange={(event) => onChange(event.target.value as SeverityLabel)} className={FIELD}>
      {SEVERITY_LABELS.map((label) => <option key={label} value={label}>{severityLabelTitle(label)}</option>)}
    </select>
  );
}

export function entityLabel(entity: Entity) {
  return `${ENTITY_TYPES[entity.type].label}: ${entity.value}`;
}

export async function sendIncident(url: string, method: 'POST' | 'PATCH', body: Record<string, unknown>): Promise<Incident> {
  const response = await fetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const payload = await response.json().catch(() => null);
  if (!response.ok || !payload?.incident) throw new Error(payload?.message || `Request failed (${response.status})`);
  return payload.incident;
}

export function EntityEditor({ entities, onChange, disabled }: { entities: Entity[]; onChange: (next: Entity[]) => void; disabled?: boolean }) {
  const [type, setType] = useState<EntityType>('ip');
  const [value, setValue] = useState('');
  const [invalid, setInvalid] = useState(false);

  const add = () => {
    const entity = parseEntity(type, value);
    if (!entity) {
      setInvalid(true);
      return;
    }
    if (!entities.some((item) => item.type === entity.type && item.value === entity.value)) onChange([...entities, entity]);
    setValue('');
    setInvalid(false);
  };

  return (
    <div className="space-y-2">
      {entities.length ? (
        <ul className="flex flex-wrap gap-2">
          {entities.map((entity) => (
            <li key={`${entity.type}:${entity.value}`} className="inline-flex max-w-full items-center gap-1.5 rounded border border-white/10 bg-white/[0.04] py-1 pl-2 pr-1 text-sm text-slate-200">
              <span className="truncate" title={entityLabel(entity)}>{entityLabel(entity)}</span>
              <button type="button" disabled={disabled} onClick={() => onChange(entities.filter((item) => item !== entity))} aria-label={`Remove ${entityLabel(entity)}`} className="rounded p-0.5 text-slate-400 hover:text-white disabled:opacity-50">
                <X className="h-3.5 w-3.5" />
              </button>
            </li>
          ))}
        </ul>
      ) : null}
      <div className="flex flex-col gap-2 sm:flex-row">
        <select value={type} disabled={disabled} onChange={(event) => setType(event.target.value as EntityType)} aria-label="Entity type" className={`${FIELD} sm:w-36`}>
          {ENTITY_KEYS.map((key) => <option key={key} value={key}>{ENTITY_TYPES[key].label}</option>)}
        </select>
        <input
          value={value}
          disabled={disabled}
          onChange={(event) => { setValue(event.target.value); setInvalid(false); }}
          onKeyDown={(event) => { if (event.key === 'Enter') { event.preventDefault(); add(); } }}
          placeholder={ENTITY_TYPES[type].placeholder}
          aria-label="Entity value"
          aria-invalid={invalid}
          className={`${FIELD} min-w-0 flex-1`}
        />
        <button type="button" disabled={disabled || !value.trim()} onClick={add} className={SECONDARY_BUTTON}>Add</button>
      </div>
      {invalid ? <p className="text-sm text-red-300">Enter a valid {ENTITY_TYPES[type].label.toLowerCase()}.</p> : null}
    </div>
  );
}
