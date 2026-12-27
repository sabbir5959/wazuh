"use client";

import { useId, useState } from 'react';
import Link from 'next/link';
import { Check, Eye, EyeOff, Info, KeyRound, Loader2, Lock, ShieldCheck, X } from 'lucide-react';
import { AUTH_FIELD, AuthCard } from './auth-card';
import { signOut, useMe } from './session-context';

const MIN = 10;

function kindsIn(password: string) {
  return [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((pattern) => pattern.test(password)).length;
}

function rules(password: string, username: string) {
  return [
    { text: `At least ${MIN} characters`, ok: password.length >= MIN },
    { text: 'Three of: lowercase, uppercase, number, symbol', ok: kindsIn(password) >= 3 },
    { text: 'Does not contain your username', ok: Boolean(password) && (!username || !password.toLowerCase().includes(username.toLowerCase())) }
  ];
}

/** 0 = empty, 1 = weak … 4 = strong. Only a hint; the rules above are what the server enforces. */
function strengthOf(password: string) {
  if (!password) return 0;
  const kinds = kindsIn(password);
  let score = 1;
  if (password.length >= MIN) score += 1;
  if (password.length >= 14 && kinds >= 3) score += 1;
  if (password.length >= 12 && kinds === 4) score += 1;
  return Math.min(score, 4);
}

const STRENGTH = [
  { label: '', bar: '', text: '' },
  { label: 'Too weak', bar: 'bg-red-500', text: 'text-red-300' },
  { label: 'Fair', bar: 'bg-amber-500', text: 'text-amber-300' },
  { label: 'Good', bar: 'bg-sky-500', text: 'text-sky-300' },
  { label: 'Strong', bar: 'bg-emerald-500', text: 'text-emerald-300' }
];

/** One password box: icon on the left, show/hide on the right — same shape as the sign-in fields. */
function PasswordField({
  label, value, onChange, show, onToggleShow, autoComplete, autoFocus, describedBy, flat
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  show: boolean;
  onToggleShow: () => void;
  autoComplete: string;
  autoFocus?: boolean;
  describedBy?: string;
  flat?: boolean;
}) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="block text-sm font-medium text-slate-300">{label}</label>
      <div className="relative">
        <KeyRound className="pointer-events-none absolute left-3 top-1/2 mt-0.5 h-4 w-4 -translate-y-1/2 text-slate-500" />
        <input
          id={id}
          type={show ? 'text' : 'password'}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          autoComplete={autoComplete}
          autoFocus={autoFocus}
          required
          placeholder="••••••••••"
          aria-describedby={describedBy}
          className={`${AUTH_FIELD} pl-10 pr-11 font-mono tracking-wide ${flat ? 'rounded-b-none' : ''}`}
        />
        <button
          type="button"
          onClick={onToggleShow}
          aria-label={show ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}
          aria-pressed={show}
          className="absolute right-2 top-1/2 mt-0.5 -translate-y-1/2 rounded p-1.5 text-slate-500 transition hover:bg-white/5 hover:text-slate-200"
        >
          {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
        </button>
      </div>
    </div>
  );
}

export function ChangePasswordPage() {
  const { me } = useMe();
  const forced = me?.user.mustChangePassword ?? false;
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [showCurrent, setShowCurrent] = useState(false);
  const [showNext, setShowNext] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const checks = rules(next, me?.user.username ?? '');
  const matches = Boolean(confirm) && confirm === next;
  const valid = checks.every((item) => item.ok) && matches && Boolean(current);
  const strength = strengthOf(next);
  const meter = STRENGTH[strength];

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const response = await fetch('/api/auth/password', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ currentPassword: current, newPassword: next }) });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      window.location.href = payload.home || '/';
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Request failed');
      setBusy(false);
    }
  };

  return (
    <AuthCard
      title={forced ? 'Set your own password' : 'Change password'}
      subtitle={forced
        ? `Welcome${me ? `, ${me.user.name}` : ''}. Pick a password only you know to finish signing in.`
        : 'Other browsers signed in to your account will be signed out.'}
    >
      <form onSubmit={(event) => void submit(event)} className="space-y-5">
        {/* Lets password managers save the new password under the right account. */}
        <input type="text" name="username" autoComplete="username" value={me?.user.username ?? ''} readOnly hidden />

        {forced ? (
          <p className="flex gap-2.5 rounded-md border border-brand-500/25 bg-brand-500/[0.07] px-3 py-2.5 text-xs leading-relaxed text-slate-300">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-brand-300" />
            <span>The password you were given works only once. Administrators cannot see the one you set here.</span>
          </p>
        ) : null}

        <PasswordField
          label={forced ? 'Password you were given' : 'Current password'}
          value={current}
          onChange={setCurrent}
          show={showCurrent}
          onToggleShow={() => setShowCurrent((value) => !value)}
          autoComplete="current-password"
          autoFocus
        />

        <div className="h-px bg-white/5" />

        <div>
          <PasswordField
            label="New password"
            value={next}
            onChange={setNext}
            show={showNext}
            onToggleShow={() => setShowNext((value) => !value)}
            autoComplete="new-password"
            describedBy="password-rules"
            flat
          />
          {/* Rules sit attached under the box they belong to, not floating between fields. */}
          <div id="password-rules" className="rounded-b-md border border-t-0 border-white/10 bg-slate-950/40 px-3 py-2.5">
            <div className="flex items-center gap-2">
              <div className="flex h-1 flex-1 gap-1" aria-hidden="true">
                {[1, 2, 3, 4].map((step) => (
                  <span key={step} className={`h-1 flex-1 rounded-full transition-colors ${step <= strength ? meter.bar : 'bg-white/10'}`} />
                ))}
              </div>
              <span className={`w-16 text-right text-[11px] font-medium ${meter.text || 'text-slate-500'}`}>
                {meter.label || 'Strength'}
              </span>
            </div>
            <ul className="mt-2.5 space-y-1.5">
              {checks.map((item) => (
                <li key={item.text} className={`flex items-start gap-2 text-xs leading-snug ${item.ok ? 'text-emerald-300' : 'text-slate-400'}`}>
                  <span className={`mt-px flex h-4 w-4 shrink-0 items-center justify-center rounded-full border transition-colors ${item.ok ? 'border-emerald-400/40 bg-emerald-500/15 text-emerald-300' : 'border-white/15 text-slate-600'}`}>
                    {item.ok ? <Check className="h-2.5 w-2.5" strokeWidth={3} /> : <span className="h-1 w-1 rounded-full bg-current" />}
                  </span>
                  {item.text}
                </li>
              ))}
            </ul>
          </div>
        </div>

        <div>
          <PasswordField
            label="Confirm new password"
            value={confirm}
            onChange={setConfirm}
            show={showNext}
            onToggleShow={() => setShowNext((value) => !value)}
            autoComplete="new-password"
            describedBy="confirm-state"
          />
          <p id="confirm-state" aria-live="polite" className="mt-1.5 min-h-[1rem] text-xs">
            {!confirm ? null : matches
              ? <span className="inline-flex items-center gap-1.5 text-emerald-300"><Check className="h-3.5 w-3.5" strokeWidth={3} />Both passwords match</span>
              : <span className="inline-flex items-center gap-1.5 text-red-300"><X className="h-3.5 w-3.5" strokeWidth={3} />Passwords do not match</span>}
          </p>
        </div>

        {error ? <div role="alert" className="rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">{error}</div> : null}

        <button
          type="submit"
          disabled={busy || !valid}
          className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-gradient-to-r from-brand-600 to-brand-500 px-4 py-2.5 text-sm font-semibold text-[#04141b] shadow-[0_8px_24px_-10px_rgb(var(--brand-500)/0.8)] transition hover:from-brand-500 hover:to-brand-400 disabled:opacity-50 disabled:shadow-none"
        >
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldCheck className="h-4 w-4" />}{busy ? 'Saving…' : 'Save new password'}
        </button>

        <div className="flex items-center justify-between border-t border-white/5 pt-4 text-sm">
          {forced
            ? <span className="inline-flex items-center gap-1.5 text-xs text-slate-500"><Lock className="h-3 w-3" />Required before you can continue</span>
            : <Link href="/" className="text-slate-400 transition hover:text-white">Cancel</Link>}
          <button type="button" onClick={() => void signOut()} className="text-slate-400 transition hover:text-white">Sign out</button>
        </div>
      </form>
    </AuthCard>
  );
}
