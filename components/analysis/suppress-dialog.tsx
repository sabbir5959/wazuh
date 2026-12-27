"use client";

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import { AlertTriangle, ArrowRight, Check, CheckCircle2, Copy, FileCode2, Loader2, ShieldOff, X } from 'lucide-react';
import { RestartManager } from './restart-manager';
import type { NoiseSuggestion } from '@/lib/wazuh/rule-analytics';

// Applying a noise suggestion, end to end: the dashboard works out the edit to
// the noise rules file under etc/rules, shows it in place in the real file, and writes it once the
// analyst has said yes. Copying the snippet is still there for anyone who would rather do it by
// hand — this just removes the part where you pick a free rule ID and find the right <group>.

// `basis` is the report's one-line explanation of the suggested numbers. It rides along on the
// state and is ignored by the API, which keeps only what goes into the rule.
type Correlation = { frequency: number; timeframe: number; level: number; ignore: number; scope: 'source' | 'any'; basis?: string };

type Plan = {
  file: string;
  path: string;
  filename: string;
  childId: string;
  correlationId: string | null;
  correlation: Correlation | null;
  requestedId: string | null;
  placement: 'existing-group' | 'new-group' | 'new-file';
  block: string;
  before: string;
  after: string;
  added: { start: number; end: number };
  existing: { id: string; level: number } | null;
  existingElsewhere: { id: string; level: number; file: string } | null;
  fingerprint: string;
  notes: string[];
};

type Validation = { ok: boolean; errors: string[] };
export type Applied = { childId: string; file: string; watch: { id: string; frequency: number; timeframe: number; level: number } | null; validation: Validation | null };

type Target = NonNullable<NoiseSuggestion['apply']>;

const CONTEXT_LINES = 6;
// Remembered so every suppression from this browser lands in the same file; the server decides
// the default, so the name itself is never hard-coded here.
const FILE_KEY = 'soc.noise.suppression-file';

async function post(body: Record<string, unknown>) {
  const response = await fetch('/api/ruleset/suppress', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  const payload = await response.json().catch(() => null);
  return { response, payload };
}

/** The file as it would be saved, with the new lines marked. */
function FilePreview({ plan, whole, onToggle }: { plan: Plan; whole: boolean; onToggle: () => void }) {
  const lines = plan.after.replace(/\n$/, '').split('\n');
  const from = whole ? 1 : Math.max(1, plan.added.start - CONTEXT_LINES);
  const to = whole ? lines.length : Math.min(lines.length, plan.added.end + CONTEXT_LINES);
  const hiddenBefore = from - 1;
  const hiddenAfter = lines.length - to;

  return (
    <div className="overflow-hidden rounded-md border border-white/10 bg-slate-950/80">
      <div className="flex items-center gap-2 border-b border-white/10 px-3 py-2 text-xs text-slate-400">
        <FileCode2 className="h-3.5 w-3.5 shrink-0 text-slate-500" />
        <span className="truncate font-mono text-slate-300">{plan.path}</span>
        {lines.length > to - from + 1 || hiddenBefore ? (
          <button type="button" onClick={onToggle} className="ml-auto shrink-0 text-xs text-brand-300 underline hover:text-brand-200">
            {whole ? 'Show the change only' : `Show the whole file (${lines.length} lines)`}
          </button>
        ) : null}
      </div>
      <div className="max-h-72 overflow-auto">
        {hiddenBefore ? <div className="px-3 py-1 text-xs text-slate-600">… {hiddenBefore} line{hiddenBefore === 1 ? '' : 's'} above</div> : null}
        <pre className="font-mono text-xs leading-5">
          {lines.slice(from - 1, to).map((line, index) => {
            const number = from + index;
            const added = number >= plan.added.start && number <= plan.added.end;
            return (
              <div key={number} className={`flex ${added ? 'bg-emerald-500/10' : ''}`}>
                <span className={`w-10 shrink-0 select-none pr-2 text-right ${added ? 'text-emerald-400/70' : 'text-slate-700'}`}>{number}</span>
                <span className={`w-4 shrink-0 select-none ${added ? 'text-emerald-400' : 'text-slate-800'}`}>{added ? '+' : ' '}</span>
                <span className={`whitespace-pre pr-3 ${added ? 'text-emerald-100' : 'text-slate-400'}`}>{line || ' '}</span>
              </div>
            );
          })}
        </pre>
        {hiddenAfter ? <div className="px-3 py-1 text-xs text-slate-600">… {hiddenAfter} line{hiddenAfter === 1 ? '' : 's'} below</div> : null}
      </div>
    </div>
  );
}

const DEFAULT_WATCH: Correlation = { frequency: 20, timeframe: 300, level: 10, ignore: 0, scope: 'source' };

function NumberField({ label, value, min, max, step, suffix, onChange }: { label: string; value: number; min: number; max: number; step?: number; suffix?: string; onChange: (value: number) => void }) {
  return (
    <label className="flex flex-col gap-1 text-xs text-slate-400">
      {label}
      <span className="flex items-center gap-1.5">
        <input
          type="number"
          value={value}
          min={min}
          max={max}
          step={step ?? 1}
          onChange={(event) => {
            const next = Number(event.target.value);
            if (Number.isFinite(next)) onChange(Math.min(Math.max(next, min), max));
          }}
          className="w-20 rounded-md border border-white/10 bg-slate-950/70 px-2 py-1.5 text-sm tabular-nums text-slate-100 outline-none focus:border-brand-500/40"
        />
        {suffix ? <span className="text-slate-500">{suffix}</span> : null}
      </span>
    </label>
  );
}

/**
 * The part that decides whether this is a fix or a blind spot. Silencing the rule removes every
 * alert it would ever raise; the companion rule puts one back for the shape that still matters —
 * one source producing a burst of the same event.
 */
function WatchControls({ watch, suggested, sources, onChange }: { watch: Correlation | null; suggested: Correlation | null; sources: number; onChange: (value: Correlation | null) => void }) {
  // With no address on the events, same_source_ip has nothing to group by and the rule would never
  // fire. Offering the choice would be offering a safety net with a hole in it.
  const perSourcePossible = sources > 0;
  const start = suggested ?? { ...DEFAULT_WATCH, scope: perSourcePossible ? 'source' : 'any' };
  return (
    <div className={`rounded-md border px-3 py-2.5 ${watch ? 'border-sky-500/30 bg-sky-500/[0.06]' : 'border-amber-500/30 bg-amber-500/[0.06]'}`}>
      <label className="flex cursor-pointer items-start gap-2.5">
        <input
          type="checkbox"
          checked={watch !== null}
          onChange={(event) => onChange(event.target.checked ? start : null)}
          className="mt-0.5 h-4 w-4 shrink-0 accent-sky-500"
        />
        <span className="min-w-0">
          <span className="text-sm font-medium text-white">Keep alerting on a burst</span>
          <span className="mt-0.5 block text-xs text-slate-400">
            {watch
              ? 'A second rule watches the silenced events and raises one alert when they come in a burst. The per-event noise goes; a scan or a misconfigured host does not.'
              : 'Off: nothing about this rule will raise an alert again until the suppression is removed. The events are still stored and searchable, but nobody is told.'}
          </span>
          {suggested ? <span className="mt-1 block text-xs text-slate-500">{suggested.basis}</span> : null}
        </span>
      </label>
      {watch ? (
        <div className="mt-3 flex flex-wrap items-end gap-3 pl-7">
          <label className="flex flex-col gap-1 text-xs text-slate-400">
            Count them
            <select
              value={watch.scope}
              onChange={(event) => onChange({ ...watch, scope: event.target.value === 'any' ? 'any' : 'source' })}
              className="rounded-md border border-white/10 bg-slate-950/70 px-2 py-1.5 text-sm text-slate-100 outline-none focus:border-brand-500/40"
            >
              <option value="source" disabled={!perSourcePossible}>per source address{perSourcePossible ? '' : ' — no address on these events'}</option>
              <option value="any">all together</option>
            </select>
          </label>
          <NumberField label="Alerts" value={watch.frequency} min={2} max={100} onChange={(frequency) => onChange({ ...watch, frequency })} />
          <NumberField label="Within" value={Math.round(watch.timeframe / 60)} min={1} max={1440} suffix="min" onChange={(minutes) => onChange({ ...watch, timeframe: minutes * 60 })} />
          <NumberField label="Alert level" value={watch.level} min={1} max={15} onChange={(level) => onChange({ ...watch, level })} />
          <NumberField label="Then quiet for" value={Math.round(watch.ignore / 60)} min={0} max={120} suffix="min" onChange={(minutes) => onChange({ ...watch, ignore: minutes * 60 })} />
        </div>
      ) : null}
      {watch?.scope === 'source' && !perSourcePossible ? (
        <div className="mt-2 flex items-start gap-2 pl-7 text-xs text-amber-200">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          No source address was seen on these events in this window, so grouping by source would never reach the threshold. Count them all together instead.
        </div>
      ) : null}
    </div>
  );
}

function CopySnippet({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={() => {
        navigator.clipboard.writeText(text).then(
          () => { setCopied(true); window.setTimeout(() => setCopied(false), 1500); },
          () => undefined
        );
      }}
      className="inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.04] px-2.5 py-2 text-sm text-slate-300 hover:bg-white/[0.08] hover:text-white"
    >
      {copied ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
      {copied ? 'Copied' : 'Copy instead'}
    </button>
  );
}

export function SuppressDialog({ target, onClose, onApplied, onRefresh }: { target: Target; onClose: () => void; onApplied: (applied: Applied) => void; onRefresh: () => void }) {
  const [file, setFile] = useState<string | null>(() => (typeof window === 'undefined' ? null : window.localStorage.getItem(FILE_KEY)));
  const [defaultFile, setDefaultFile] = useState<string | null>(null);
  // Starts from what the report worked out of the traffic; null means it judged a burst rule
  // useless here, and the analyst can still turn one on.
  const [watch, setWatch] = useState<Correlation | null>(target.correlation);
  const [yourFiles, setYourFiles] = useState<string[]>([]);
  const [plan, setPlan] = useState<Plan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [conflict, setConflict] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [whole, setWhole] = useState(false);
  const [done, setDone] = useState<{ message: string; validation: Validation | null; childId: string; rules: number; startedAt: string | null } | null>(null);

  const preview = useCallback(async () => {
    setError(null);
    setPlan(null);
    try {
      const { response, payload } = await post({ mode: 'preview', ruleId: target.ruleId, label: target.label, count: target.count, preferredId: target.childId, file: file ?? undefined, correlation: watch });
      if (!response.ok) throw new Error(payload?.error || payload?.message || 'The change could not be worked out');
      const next = payload.plan as Plan;
      setPlan(next);
      // Asking with no file is how we learn which one the server treats as the default, so the
      // name of the dedicated noise file lives in one place.
      if (file === null) setDefaultFile(next.filename);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'The change could not be worked out');
    }
  }, [target, file, watch]);

  // Debounced: the numbers are typed, and each change re-reads the file to re-plan the edit.
  useEffect(() => {
    const timer = window.setTimeout(() => void preview(), 300);
    return () => window.clearTimeout(timer);
  }, [preview]);

  // Your own rule files, so a suppression can go somewhere else if that is where you keep them.
  useEffect(() => {
    let alive = true;
    fetch('/api/ruleset/files?kind=rules', { cache: 'no-store' })
      .then((response) => response.json())
      .then((payload: { files?: Array<{ filename: string; custom: boolean }> }) => {
        if (alive) setYourFiles((payload.files ?? []).filter((item) => item.custom).map((item) => item.filename));
      })
      .catch(() => undefined);
    return () => { alive = false; };
  }, []);

  const chooseFile = (name: string) => {
    setFile(name);
    setConflict(null);
    try { window.localStorage.setItem(FILE_KEY, name); } catch { /* private mode; the choice just will not stick */ }
  };

  const forgetFile = () => {
    setFile(null);
    setConflict(null);
    try { window.localStorage.removeItem(FILE_KEY); } catch { /* nothing was stored anyway */ }
  };

  const options = [...new Set([defaultFile, plan?.filename, ...yourFiles].filter((name): name is string => Boolean(name)))];

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape' && !busy) onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [busy, onClose]);

  const save = async () => {
    if (!plan) return;
    setBusy(true);
    setError(null);
    setConflict(null);
    try {
      const { response, payload } = await post({
        mode: 'apply',
        ruleId: target.ruleId,
        label: target.label,
        count: target.count,
        preferredId: target.childId,
        file: plan.filename,
        correlation: watch,
        fingerprint: plan.fingerprint
      });
      // Someone else edited the file between the preview and this click: show the new one instead
      // of writing over their change.
      if (response.status === 409) {
        setPlan(payload.plan as Plan);
        setConflict(payload?.message ?? 'The file changed since this preview was made.');
        return;
      }
      if (!response.ok) throw new Error(payload?.error || payload?.message || 'The rule could not be suppressed');
      const result = {
        message: String(payload.message ?? 'Saved'),
        validation: (payload.validation ?? null) as Validation | null,
        childId: String(payload.plan?.childId ?? plan.childId),
        rules: payload.plan?.correlationId ? 2 : 1,
        // Read before the restart, so the watcher can tell the new analysisd from the old one.
        startedAt: await fetch('/api/ruleset/suppress', { cache: 'no-store' })
          .then((response) => (response.ok ? response.json() : null))
          .then((list) => (list?.analysisdStartedAt as string | null) ?? null)
          .catch(() => null)
      };
      setDone(result);
      if (payload.written) {
        const written = (payload.plan ?? plan) as Plan;
        onApplied({
          childId: result.childId,
          file: written.file,
          watch: written.correlationId && written.correlation ? { id: written.correlationId, ...written.correlation } : null,
          validation: result.validation
        });
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'The rule could not be suppressed');
    } finally {
      setBusy(false);
    }
  };

  // Nothing to write if a level-0 child already exists, wherever it lives.
  const already = plan?.existing?.level === 0
    ? { id: plan.existing.id, file: plan.file }
    : plan?.existingElsewhere?.level === 0
      ? { id: plan.existingElsewhere.id, file: plan.existingElsewhere.file }
      : null;

  return (
    <div className="fixed inset-0 z-[90] flex items-center justify-center p-4">
      <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={() => (busy ? undefined : onClose())} aria-hidden />
      <div role="dialog" aria-modal="true" aria-labelledby="suppress-title" className="relative flex max-h-[88vh] w-full max-w-3xl flex-col overflow-hidden rounded-xl border border-white/10 bg-surface shadow-2xl">
        <div className="flex items-start gap-3 border-b border-white/10 p-5">
          <span className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-full border ${done ? 'border-emerald-400/30 bg-emerald-400/10 text-emerald-300' : 'border-brand-500/30 bg-brand-500/10 text-brand-300'}`}>
            {done ? <CheckCircle2 className="h-5 w-5" /> : <ShieldOff className="h-5 w-5" />}
          </span>
          <div className="min-w-0 flex-1">
            <h2 id="suppress-title" className="text-base font-semibold text-white">{done ? 'Rule suppressed' : `Suppress rule ${target.ruleId}`}</h2>
            <p className="mt-1 text-sm text-slate-400 break-words">{target.label}</p>
          </div>
          <button type="button" onClick={onClose} disabled={busy} className="shrink-0 rounded-md p-1 text-slate-400 hover:bg-white/[0.06] hover:text-white disabled:opacity-40" aria-label="Close">
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-5">
          {error ? (
            <div className="flex items-start gap-2 rounded-md border border-red-500/40 bg-red-500/[0.08] px-3 py-2 text-sm text-red-100">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
              <div className="min-w-0">
                {error}
                {/* A remembered file that has since been deleted or renamed would otherwise leave
                    nothing to click: the picker only renders once a plan came back. */}
                {file !== null ? (
                  <button type="button" onClick={forgetFile} className="ml-1 underline hover:text-white">Use the file kept for noise rules instead</button>
                ) : null}
              </div>
            </div>
          ) : null}

          {!plan && !error && !done ? <div className="py-8 text-center text-sm text-slate-400"><Loader2 className="mr-2 inline h-4 w-4 animate-spin" />Working out the change…</div> : null}

          {plan && !done ? (
            <>
              {conflict ? (
                <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/[0.08] px-3 py-2 text-sm text-amber-100">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                  <div>{conflict} The preview below is the current file — check it, then save again.</div>
                </div>
              ) : null}

              {already ? (
                <div className="flex items-start gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/[0.07] px-3 py-2 text-sm text-emerald-100">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  <div>Rule {target.ruleId} is already suppressed by rule <span className="font-mono">{already.id}</span> in <span className="font-mono">{already.file}</span>. Nothing needs to be written.</div>
                </div>
              ) : null}

              {!already && (plan.existing || plan.existingElsewhere) ? (
                <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/[0.08] px-3 py-2 text-sm text-amber-100">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                  <div>
                    Rule <span className="font-mono">{(plan.existing ?? plan.existingElsewhere)!.id}</span> in{' '}
                    <span className="font-mono">{plan.existing ? plan.file : plan.existingElsewhere!.file}</span> already builds on rule {target.ruleId} at level{' '}
                    {(plan.existing ?? plan.existingElsewhere)!.level}. Adding this one as well means both match — check that is what you want.
                  </div>
                </div>
              ) : null}

              <WatchControls watch={watch} suggested={target.correlation} sources={target.sources} onChange={setWatch} />

              <div className="flex flex-wrap items-end gap-3 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2.5">
                <label className="flex min-w-0 flex-col gap-1 text-xs text-slate-400">
                  Write it to
                  <select
                    value={plan.filename}
                    onChange={(event) => chooseFile(event.target.value)}
                    className="rounded-md border border-white/10 bg-slate-950/70 px-2 py-1.5 font-mono text-sm text-slate-100 outline-none focus:border-brand-500/40"
                  >
                    {options.map((name) => (
                      <option key={name} value={name}>{name}{name === defaultFile ? ' — kept for noise rules only' : ''}</option>
                    ))}
                  </select>
                </label>
                <p className="min-w-[14rem] flex-1 text-xs text-slate-500">
                  {plan.filename === defaultFile
                    ? 'Every suppression goes here and nothing else does, so this one file is the record of what the SOC has silenced. Your choice is remembered for the next one.'
                    : 'Suppressions mixed in with hand-written rules are hard to tell apart later. The file above is kept for noise alone.'}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-slate-400">
                <span>Rule <span className="font-mono text-slate-200">{plan.childId}</span> at level 0</span>
                {plan.correlationId ? (
                  <>
                    <span className="text-slate-600">·</span>
                    <span>rule <span className="font-mono text-slate-200">{plan.correlationId}</span> at level {plan.correlation?.level} for {plan.correlation?.frequency} {plan.correlation?.scope === 'source' ? 'from one source' : 'in total'}</span>
                  </>
                ) : null}
                <span className="text-slate-600">·</span>
                <span>{plan.placement === 'existing-group' ? 'into the existing noise_suppression group' : plan.placement === 'new-group' ? 'in a new noise_suppression group' : 'in a new file'}</span>
              </div>

              <FilePreview plan={plan} whole={whole} onToggle={() => setWhole((value) => !value)} />

              <ul className="list-disc space-y-0.5 pl-5 text-xs text-slate-400">
                {plan.notes.map((note) => <li key={note}>{note}</li>)}
              </ul>
            </>
          ) : null}

          {done ? (
            <>
              <div className="flex items-start gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/[0.07] px-3 py-2 text-sm text-emerald-100">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                <div>
                  {done.rules === 2 ? <>Rules <span className="font-mono">{done.childId}</span> and <span className="font-mono">{plan?.correlationId}</span> were written</> : <>Rule <span className="font-mono">{done.childId}</span> was written</>} to <span className="font-mono">{plan?.filename}</span>.
                </div>
              </div>

              {done.validation ? (
                done.validation.ok ? (
                  <div className="flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-300">
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />The manager parses its configuration and ruleset without errors.
                  </div>
                ) : (
                  <div className="rounded-md border border-red-500/40 bg-red-500/[0.08] px-3 py-2 text-sm text-red-100">
                    <div className="flex items-center gap-2 font-medium"><AlertTriangle className="h-4 w-4 shrink-0 text-red-400" />The manager cannot parse its configuration</div>
                    <ul className="mt-1 list-disc space-y-0.5 pl-6 text-xs text-red-100/80">
                      {done.validation.errors.slice(0, 6).map((line) => <li key={line}>{line}</li>)}
                    </ul>
                    <div className="mt-1.5 text-xs text-red-100/80">Fix it in the ruleset editor before restarting — analysisd will not start while this is true.</div>
                  </div>
                )
              ) : null}

              {done.validation?.ok === false ? null : (
                <div className="flex flex-wrap items-center gap-3 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2.5">
                  <span className="text-sm text-slate-400">Not loaded yet.</span>
                  {/* Tells the page to re-read the listing, so the card stops saying "not live". */}
                  <RestartManager rules={done.rules} startedAt={done.startedAt} onDone={onRefresh} compact />
                </div>
              )}
            </>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-white/10 bg-slate-950/40 px-5 py-4">
          {done ? (
            <>
              <Link href={`/ruleset/files?kind=rules&file=${encodeURIComponent(plan?.filename ?? '')}&dir=etc/rules`} className="mr-auto inline-flex items-center gap-1 text-sm text-brand-300 hover:text-brand-200">
                Open <span className="font-mono">{plan?.filename}</span> <ArrowRight className="h-3.5 w-3.5" />
              </Link>
              <button type="button" onClick={onClose} className="rounded-md bg-brand-500 px-4 py-2 text-sm font-medium text-[#04141b] hover:bg-brand-600">Done</button>
            </>
          ) : (
            <>
              {plan ? <div className="mr-auto"><CopySnippet text={plan.block.replace(/^ {2}/gm, '')} /></div> : null}
              <button type="button" onClick={onClose} disabled={busy} className="rounded-md border border-white/10 bg-white/[0.04] px-4 py-2 text-sm text-slate-200 hover:bg-white/[0.08] disabled:opacity-40">Cancel</button>
              <button
                type="button"
                onClick={() => void save()}
                disabled={!plan || busy || Boolean(already)}
                title={already ? 'This rule is already suppressed in the file' : undefined}
                className="inline-flex items-center gap-2 rounded-md bg-brand-500 px-4 py-2 text-sm font-medium text-[#04141b] hover:bg-brand-600 disabled:opacity-40"
              >
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldOff className="h-4 w-4" />}
                {busy ? 'Saving…' : conflict ? 'Save anyway' : plan ? `Save to ${plan.filename}` : 'Save'}
              </button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
