"use client";

import { useEffect, useState } from 'react';
import { UserCheck } from 'lucide-react';
import { FIELD } from './incident-ui';
import type { AssigneeCandidate } from '@/lib/wazuh/assignee-types';

// Picking an owner from the real accounts rather than typing a name. A typed name can be a typo, and
// a typo owns nothing and is told nothing — so the list is the only way in, and the API refuses
// anything that is not an account which can work incidents.

type Payload = { status: string; message?: string; assignees: AssigneeCandidate[] };

/** Loaded once per page: the list changes when accounts change, not while you work. */
export function useAssignees() {
  const [state, setState] = useState<{ list: AssigneeCandidate[]; loading: boolean; error: string | null }>({ list: [], loading: true, error: null });

  useEffect(() => {
    let alive = true;
    fetch('/api/incidents/assignees', { cache: 'no-store' })
      .then(async (response) => (await response.json()) as Payload)
      .then((payload) => {
        if (!alive) return;
        setState({ list: payload.assignees ?? [], loading: false, error: payload.status === 'connected' ? null : payload.message ?? 'Could not load the list of people' });
      })
      .catch(() => { if (alive) setState({ list: [], loading: false, error: 'Could not load the list of people' }); });
    return () => { alive = false; };
  }, []);

  return state;
}

/** "3 open · 1 investigating" — enough to see who is already loaded before adding to their pile. */
export function loadLabel(candidate: AssigneeCandidate) {
  if (!candidate.openCount) return 'free';
  const parts = [
    candidate.byStatus.open ? `${candidate.byStatus.open} open` : '',
    candidate.byStatus.investigating ? `${candidate.byStatus.investigating} investigating` : '',
    candidate.byStatus.contained ? `${candidate.byStatus.contained} contained` : ''
  ].filter(Boolean);
  return parts.join(' · ') || `${candidate.openCount} open`;
}

export function AssigneeSelect({
  value,
  onChange,
  disabled,
  id,
  me,
  candidates,
  loading,
  error
}: {
  value: string;
  onChange: (next: string) => void;
  disabled?: boolean;
  id?: string;
  me?: string | null;
  candidates: AssigneeCandidate[];
  loading: boolean;
  error: string | null;
}) {
  const known = candidates.some((candidate) => candidate.username === value);
  const chosen = candidates.find((candidate) => candidate.username === value) ?? null;

  return (
    <div>
      <select
        id={id}
        value={value}
        disabled={disabled || loading}
        onChange={(event) => onChange(event.target.value)}
        className={`${FIELD} disabled:opacity-60`}
      >
        <option value="">Unassigned</option>
        {/* An owner set before this list existed, or an account since disabled, stays visible so it
            is not silently dropped — but saving asks for someone from the list. */}
        {value && !known ? <option value={value}>{value} — not an active account</option> : null}
        {candidates.map((candidate) => (
          <option key={candidate.username} value={candidate.username}>
            {candidate.name}
            {candidate.name !== candidate.username ? ` (${candidate.username})` : ''} — {loadLabel(candidate)}
            {candidate.canEdit ? '' : ' · read-only role'}
          </option>
        ))}
      </select>

      {loading ? <p className="mt-1 text-xs text-slate-500">Loading the team…</p> : null}
      {error ? <p className="mt-1 text-xs text-amber-300">{error}</p> : null}
      {value && !known && !loading && !error ? (
        <p className="mt-1 text-xs text-amber-300">&quot;{value}&quot; is not an active account that can work incidents, so nobody is being notified. Pick someone from the list.</p>
      ) : null}
      {chosen ? (
        <p className="mt-1 text-xs text-slate-500">
          {chosen.roleName} · {chosen.openCount ? `${chosen.openCount} open incident${chosen.openCount === 1 ? '' : 's'} already` : 'nothing open right now'}
          {chosen.canEdit ? '' : ' · their role can read incidents but not change them'}
        </p>
      ) : null}

      {me && value !== me && candidates.some((candidate) => candidate.username === me) ? (
        <button type="button" disabled={disabled} onClick={() => onChange(me)} className="mt-1.5 inline-flex items-center gap-1.5 text-sm text-brand-300 hover:text-brand-200 disabled:opacity-50">
          <UserCheck className="h-3.5 w-3.5" />Assign to me
        </button>
      ) : null}
    </div>
  );
}
