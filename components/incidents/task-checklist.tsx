"use client";

import { useState, type FormEvent } from 'react';
import { Check, ListChecks, Loader2, Lock, Plus, Trash2 } from 'lucide-react';
import { confirmDialog } from '@/components/soc/confirm-dialog';
import { FIELD, PANEL, SECONDARY_BUTTON } from './incident-ui';
import { incidentProgress, isClosedStatus, type Incident } from '@/lib/wazuh/incident-types';
import { timeAgo } from '@/lib/wazuh/priority';

// The response steps. Status says which stage the incident is in; this says what is actually left to
// do and who did what — which is the thing an analyst mid-investigation needs, and the thing that
// makes "is this finished?" answerable by someone who was not doing the work.

type Patch = Record<string, unknown>;

export function TaskChecklist({ incident, busy, canEdit, roleCanEdit, me, onSave }: {
  incident: Incident;
  busy: boolean;
  /** True only when this person may actually change the steps: they own it, or nobody does. */
  canEdit: boolean;
  /** True when their role may edit incidents at all — used to explain *why* editing is off. */
  roleCanEdit: boolean;
  me: string | null;
  onSave: (patch: Patch) => Promise<boolean>;
}) {
  const [adding, setAdding] = useState('');
  const [working, setWorking] = useState<string | null>(null);
  const tasks = incident.tasks ?? [];
  const progress = incidentProgress(incident);
  const closed = isClosedStatus(incident.status);
  const mine = Boolean(incident.assignee && incident.assignee === me);
  // Someone else's work: their role is not the reason they cannot tick these, so say which it is.
  const lockedToOwner = roleCanEdit && !canEdit && Boolean(incident.assignee);

  const run = async (key: string, patch: Patch) => {
    setWorking(key);
    await onSave(patch);
    setWorking(null);
  };

  const add = async (event: FormEvent) => {
    event.preventDefault();
    const text = adding.trim();
    if (!text) return;
    setAdding('');
    await run('add', { task: { action: 'add', text } });
  };

  const remove = async (id: string, text: string) => {
    const ok = await confirmDialog({
      title: 'Remove this step?',
      message: <>&quot;{text}&quot; will be taken off the checklist. The incident&apos;s history keeps a line saying you removed it.</>,
      confirmLabel: 'Remove step',
      tone: 'danger'
    });
    if (ok) await run(id, { task: { action: 'remove', id } });
  };

  return (
    <section className={PANEL}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="inline-flex items-center gap-2 text-base font-semibold text-white"><ListChecks className="h-4 w-4 text-brand-300" />Response steps</h2>
          <p className="mt-0.5 text-sm text-slate-500">
            {tasks.length
              ? `${progress.done} of ${tasks.length} done${closed ? ' · the incident is closed' : ''}`
              : canEdit
                ? 'No steps yet — add the work this incident needs, so anyone can see what is left.'
                : 'No steps yet.'}
          </p>
        </div>
        {tasks.length ? (
          <span className={`shrink-0 rounded-md border px-2 py-1 text-sm font-medium tabular-nums ${progress.done === tasks.length ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300' : 'border-white/10 bg-white/[0.04] text-slate-300'}`}>
            {Math.round((progress.done / tasks.length) * 100)}%
          </span>
        ) : null}
      </div>

      {mine && !closed ? (
        <p className="mt-3 rounded-md border border-brand-500/20 bg-brand-500/[0.06] px-3 py-2 text-sm text-brand-100">
          This one is yours. Tick a step as you finish it — the progress on the incident list comes from here.
        </p>
      ) : null}

      {lockedToOwner ? (
        <p className="mt-3 flex items-start gap-2 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-400">
          <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" />
          <span>
            <span className="text-slate-300">{incident.assignee}</span> owns this incident, so only they can tick these steps off — a record of someone&apos;s own work is not something anyone else should edit.
            You can read it, leave a note, and change the status or severity. To take the work over, make yourself the owner first.
          </span>
        </p>
      ) : null}

      {tasks.length ? (
        <ul className="mt-4 space-y-1">
          {tasks.map((task) => (
            <li key={task.id} className="group flex items-start gap-3 rounded-md px-1 py-1.5 hover:bg-white/[0.02]">
              <button
                type="button"
                disabled={!canEdit || busy}
                onClick={() => void run(task.id, { task: { action: 'toggle', id: task.id } })}
                aria-pressed={task.done}
                aria-label={task.done ? `Mark "${task.text}" not done` : `Mark "${task.text}" done`}
                title={canEdit ? undefined : lockedToOwner ? `Only ${incident.assignee} can change this` : 'Your role cannot change incidents'}
                className={`mt-0.5 flex h-4.5 w-4.5 shrink-0 items-center justify-center rounded border transition disabled:cursor-not-allowed disabled:opacity-50 ${task.done ? 'border-emerald-500/50 bg-emerald-500/20 text-emerald-300' : 'border-white/20 bg-white/[0.03] text-transparent hover:border-brand-400/50'}`}
                style={{ height: '1.125rem', width: '1.125rem' }}
              >
                {working === task.id ? <Loader2 className="h-3 w-3 animate-spin text-slate-300" /> : <Check className="h-3 w-3" />}
              </button>

              <span className="min-w-0 flex-1">
                <span className={`block text-sm ${task.done ? 'text-slate-500 line-through' : 'text-slate-200'}`}>{task.text}</span>
                {task.done && task.doneBy ? (
                  <span className="block text-xs text-slate-600">{task.doneBy} · {task.doneAt ? timeAgo(task.doneAt) : ''}</span>
                ) : null}
              </span>

              {canEdit ? (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void remove(task.id, task.text)}
                  aria-label={`Remove the step "${task.text}"`}
                  className="shrink-0 rounded p-1 text-slate-600 opacity-0 transition hover:bg-white/[0.06] hover:text-red-300 focus-visible:opacity-100 group-hover:opacity-100 disabled:opacity-30"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}

      {canEdit ? (
        <div className="mt-4 space-y-2">
          <form onSubmit={add} className="flex gap-2">
            <input
              value={adding}
              onChange={(event) => setAdding(event.target.value)}
              maxLength={200}
              disabled={busy}
              placeholder="Add a step…"
              aria-label="Add a step"
              className={FIELD}
            />
            <button type="submit" disabled={busy || !adding.trim()} className={SECONDARY_BUTTON}>
              {working === 'add' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}Add
            </button>
          </form>
          {!tasks.length ? (
            <button type="button" disabled={busy} onClick={() => void run('defaults', { task: { action: 'useDefaults' } })} className="text-sm text-brand-300 hover:text-brand-200 disabled:opacity-50">
              Or start from the standard six-step checklist
            </button>
          ) : null}
        </div>
      ) : null}

      {tasks.length && progress.done === tasks.length && !closed ? (
        <p className="mt-4 rounded-md border border-emerald-500/30 bg-emerald-500/[0.07] px-3 py-2.5 text-sm text-emerald-200">
          Every step is done. Close the incident above if you agree it is finished — until then it still counts as open work.
        </p>
      ) : null}
    </section>
  );
}
