"use client";

import { useCallback, useEffect, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, Loader2, RefreshCw } from 'lucide-react';
import { useMe } from '@/components/auth/session-context';
import { confirmDialog } from '@/components/soc/confirm-dialog';

// A rule written to disk does nothing until the manager reloads its ruleset, and "go and restart
// it somewhere else" is where the job gets dropped. This does it here and watches it happen.
//
// Finished means analysisd has come back with the new ruleset, and the only honest sign of that
// is its start time changing: the Wazuh API serves /rules by reading the files, so a rule shows
// up there the moment it is written, restart or no restart. While the manager is down the poll
// simply fails, which is the expected middle of the sequence rather than an error.

const POLL_MS = 3000;
const GIVE_UP_MS = 180_000;

type Phase = 'idle' | 'starting' | 'waiting' | 'done' | 'slow' | 'failed';

export function RestartManager({ rules, startedAt, onDone, compact = false }: { rules: number; startedAt: string | null; onDone: () => void; compact?: boolean }) {
  const canRestart = useMe().can('management', 'edit');
  const [phase, setPhase] = useState<Phase>('idle');
  const [message, setMessage] = useState<string | null>(null);
  const [seconds, setSeconds] = useState(0);

  // Everything stops when the component goes away, so a closed dialog leaves no timers running.
  const timers = useRef<number[]>([]);
  useEffect(() => () => timers.current.forEach((id) => window.clearInterval(id)), []);

  const watch = useCallback(() => {
    const clickedAt = Date.now();
    const before = startedAt;
    const tick = window.setInterval(async () => {
      setSeconds(Math.round((Date.now() - clickedAt) / 1000));
      try {
        const response = await fetch('/api/ruleset/suppress', { cache: 'no-store' });
        if (response.ok) {
          const payload = await response.json();
          const now = payload?.analysisdStartedAt as string | null | undefined;
          // A different start time means analysisd came back and read the file. With no reading
          // to compare against, fall back to "it answers again and says no restart is needed".
          const back = before ? Boolean(now) && now !== before : payload?.restartNeeded === false;
          if (payload?.status === 'connected' && back) {
            window.clearInterval(tick);
            setPhase('done');
            onDone();
            return;
          }
        }
      } catch {
        // No answer yet: the manager is still down, which is the middle of the sequence.
      }
      if (Date.now() - clickedAt > GIVE_UP_MS) {
        window.clearInterval(tick);
        setPhase('slow');
      }
    }, POLL_MS);
    timers.current.push(tick);
  }, [onDone, startedAt]);

  const run = async () => {
    const ok = await confirmDialog({
      title: 'Restart the Wazuh manager?',
      message: `Alert processing pauses for a few seconds while it comes back. ${rules} rule${rules === 1 ? '' : 's'} will be live once it has.`,
      confirmLabel: 'Restart now',
      tone: 'warning'
    });
    if (!ok) return;
    setPhase('starting');
    setMessage(null);
    setSeconds(0);
    try {
      const response = await fetch('/api/management/actions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'restart-manager' })
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok || payload?.status === 'error') throw new Error(payload?.message || `The restart could not be started (${response.status})`);
      setPhase('waiting');
      watch();
    } catch (reason) {
      setPhase('failed');
      setMessage(reason instanceof Error ? reason.message : 'The restart could not be started');
    }
  };

  if (!canRestart) {
    return <span className="text-sm text-amber-200">Someone with Wazuh Management access has to restart the manager to load {rules === 1 ? 'it' : 'them'}.</span>;
  }

  if (phase === 'done') {
    return (
      <span className="inline-flex items-center gap-1.5 text-sm text-emerald-300">
        <CheckCircle2 className="h-4 w-4" />Restart complete — the rules are live
      </span>
    );
  }

  if (phase === 'starting' || phase === 'waiting') {
    return (
      <span className="inline-flex items-center gap-2 text-sm text-slate-300">
        <Loader2 className="h-4 w-4 animate-spin text-brand-400" />
        <span>Restarting the manager…{seconds > 4 ? ` ${seconds}s` : ''}</span>
        {compact ? null : <span className="text-xs text-slate-500">Alerts pause for a few seconds. This closes itself when the rules are live.</span>}
      </span>
    );
  }

  if (phase === 'slow' || phase === 'failed') {
    return (
      <span className="inline-flex flex-wrap items-center gap-2 text-sm text-amber-200">
        <AlertTriangle className="h-4 w-4 shrink-0" />
        {phase === 'failed' ? message : 'The manager has not come back yet. Check Wazuh Management.'}
        <button type="button" onClick={() => void run()} className="underline hover:text-white">Try again</button>
      </span>
    );
  }

  return (
    <button
      type="button"
      onClick={() => void run()}
      className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.04] px-3 py-1.5 text-sm text-slate-200 hover:bg-white/[0.08]"
    >
      <RefreshCw className="h-4 w-4" />Restart the manager now
    </button>
  );
}
