"use client";

import { useState } from 'react';
import Link from 'next/link';
import { Check, Circle, Eye, EyeOff, KeyRound, Loader2 } from 'lucide-react';
import { AUTH_FIELD, AuthCard } from './auth-card';
import { signOut, useMe } from './session-context';

const MIN = 10;

function rules(password: string, username: string) {
  const kinds = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((pattern) => pattern.test(password)).length;
  return [
    { text: `At least ${MIN} characters`, ok: password.length >= MIN },
    { text: 'Three of: lowercase, uppercase, numbers, symbols', ok: kinds >= 3 },
    { text: 'Does not contain your username', ok: Boolean(password) && (!username || !password.toLowerCase().includes(username.toLowerCase())) }
  ];
}

export function ChangePasswordPage() {
  const { me } = useMe();
  const forced = me?.user.mustChangePassword ?? false;
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const checks = rules(next, me?.user.username ?? '');
  const valid = checks.every((item) => item.ok) && next === confirm && Boolean(current);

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

  const type = show ? 'text' : 'password';

  return (
    <AuthCard
      title={forced ? 'Choose your own password' : 'Change password'}
      subtitle={forced
        ? `Welcome${me ? `, ${me.user.name}` : ''}. The password you were given works only once — set a new one only you know. Administrators cannot see it.`
        : 'Other browsers signed in to your account will be signed out.'}
    >
      <form onSubmit={(event) => void submit(event)} className="space-y-4">
        {/* Lets password managers save the new password under the right account. */}
        <input type="text" name="username" autoComplete="username" value={me?.user.username ?? ''} readOnly hidden />
        <label className="block text-sm text-slate-400">
          {forced ? 'Password you were given' : 'Current password'}
          <input type={type} value={current} onChange={(event) => setCurrent(event.target.value)} autoComplete="current-password" autoFocus required className={AUTH_FIELD} />
        </label>
        <label className="block text-sm text-slate-400">
          New password
          <input type={type} value={next} onChange={(event) => setNext(event.target.value)} autoComplete="new-password" required className={AUTH_FIELD} />
        </label>
        <ul className="space-y-1 text-xs">
          {checks.map((item) => (
            <li key={item.text} className={`flex items-center gap-1.5 ${item.ok ? 'text-emerald-300' : 'text-slate-500'}`}>
              {item.ok ? <Check className="h-3.5 w-3.5" /> : <Circle className="h-3.5 w-3.5" />}{item.text}
            </li>
          ))}
        </ul>
        <label className="block text-sm text-slate-400">
          Confirm new password
          <input type={type} value={confirm} onChange={(event) => setConfirm(event.target.value)} autoComplete="new-password" required className={AUTH_FIELD} />
          {confirm && confirm !== next ? <span className="mt-1 block text-xs text-red-300">Passwords do not match</span> : null}
        </label>
        <label className="flex items-center gap-2 text-sm text-slate-400">
          <input type="checkbox" checked={show} onChange={(event) => setShow(event.target.checked)} className="accent-brand-500" />
          {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}Show passwords
        </label>
        {error ? <div role="alert" className="rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">{error}</div> : null}
        <button type="submit" disabled={busy || !valid} className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-brand-500 px-4 py-2.5 text-sm font-medium text-white hover:bg-brand-600 disabled:opacity-50">
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}Save new password
        </button>
        <div className="flex justify-between text-sm">
          {forced ? <span /> : <Link href="/" className="text-slate-400 hover:text-white">Cancel</Link>}
          <button type="button" onClick={() => void signOut()} className="text-slate-400 hover:text-white">Sign out</button>
        </div>
      </form>
    </AuthCard>
  );
}
