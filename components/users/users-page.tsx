"use client";

import { useCallback, useEffect, useId, useMemo, useState } from 'react';
import { Check, Copy, Eye, EyeOff, KeyRound, Loader2, Lock, Pencil, Plus, RefreshCw, Save, ShieldCheck, Trash2, UserPlus, UserX, UserCheck, X } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { useMe } from '@/components/auth/session-context';
import { ACCESS_LEVELS, MODULES, fullPermissions, type Access, type ModuleKey, type Permissions } from '@/lib/auth/modules';
import { confirmDialog } from '@/components/soc/confirm-dialog';

const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';
const FIELD = 'mt-1 w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40 disabled:opacity-60';
const BUTTON = 'inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.04] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.08] disabled:opacity-50';
const PRIMARY = 'inline-flex items-center gap-1.5 rounded-md bg-brand-500 px-4 py-2 text-sm font-medium text-white hover:bg-brand-600 disabled:opacity-50';
const ICON_BUTTON = 'inline-flex h-8 w-8 items-center justify-center rounded-md border border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.08] hover:text-white disabled:opacity-40';

type Role = { id: string; name: string; description: string; builtin: boolean; permissions: Permissions; updatedAt: string; rank?: number };
type User = {
  id: string; username: string; name: string; email: string; roleId: string; mustChangePassword: boolean; disabled: boolean;
  createdAt: string; createdBy: string; lastLoginAt: string | null; passwordChangedAt: string | null;
};
type Credentials = { kind: 'created' | 'reset'; username: string; name: string; password: string };

const ADMIN_ROLE = 'administrator';

async function call<T>(url: string, method: string, body?: unknown): Promise<T> {
  const response = await fetch(url, { method, headers: { 'Content-Type': 'application/json' }, body: body === undefined ? '{}' : JSON.stringify(body) });
  const payload = await response.json().catch(() => null);
  if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
  return payload as T;
}

const when = (value: string | null) => (value ? new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—');

/** "Rahim Uddin" → "rahim.uddin" as a starting suggestion. */
const suggestUsername = (name: string) => name.trim().toLowerCase().normalize('NFKD').replace(/[^a-z0-9\s.-]/g, '').trim().split(/\s+/).slice(0, 2).join('.').slice(0, 32);

export function UsersPage() {
  const { me, can } = useMe();
  const editable = can('users', 'edit');
  const [tab, setTab] = useState<'users' | 'roles'>('users');
  const [users, setUsers] = useState<User[]>([]);
  const [roles, setRoles] = useState<Role[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const response = await fetch('/api/users', { cache: 'no-store' });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      setUsers(payload.users);
      setRoles(payload.roles);
      setError('');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Request failed');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void load(); }, [load]);

  return (
    <PageFrame
      eyebrow="Administration"
      title="Users & Roles"
      description="Create accounts for the SOC team and decide what each role can see and change. New users get a one-time password from you and must choose their own at first sign-in; nobody, administrators included, can see a user's password afterwards."
      actions={<button type="button" onClick={() => void load()} className={BUTTON}><RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />Refresh</button>}
    >
      <div className="flex gap-1 border-b border-white/10" role="tablist">
        {(['users', 'roles'] as const).map((key) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={tab === key}
            onClick={() => setTab(key)}
            className={`-mb-px border-b-2 px-4 py-2 text-sm ${tab === key ? 'border-brand-500 font-medium text-white' : 'border-transparent text-slate-400 hover:text-slate-200'}`}
          >
            {key === 'users' ? `Users (${users.length})` : `Roles (${roles.length})`}
          </button>
        ))}
      </div>

      {error ? <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-200">{error}</div> : null}
      {loading && !users.length ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading…</div> : null}

      {!loading || users.length ? (
        tab === 'users'
          ? <UsersTab users={users} roles={roles} meId={me?.user.id ?? ''} editable={editable} reload={load} />
          : <RolesTab users={users} roles={roles} editable={editable} reload={load} />
      ) : null}
    </PageFrame>
  );
}

// --- Users --------------------------------------------------------------------------------------

function CredentialsCard({ credentials, onClose }: { credentials: Credentials; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  const signIn = typeof window === 'undefined' ? '/login' : `${window.location.origin}/login`;
  const text = `SOC Dashboard sign-in\nAddress: ${signIn}\nUsername: ${credentials.username}\nOne-time password: ${credentials.password}\nYou will be asked to choose your own password after signing in.`;

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  return (
    <section className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-5" aria-live="polite">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-emerald-100">
            {credentials.kind === 'created' ? `Account created for ${credentials.name}` : `Password reset for ${credentials.name}`}
          </h2>
          <p className="mt-1 text-sm text-emerald-200/80">Give these to the user. The password is shown <strong>only now</strong> — after you close this it cannot be shown again (you can reset it).</p>
        </div>
        <button type="button" onClick={onClose} className={ICON_BUTTON} aria-label="Close"><X className="h-4 w-4" /></button>
      </div>
      <dl className="mt-4 grid gap-3 sm:grid-cols-[auto_1fr] sm:gap-x-6">
        <dt className="text-sm text-emerald-200/70">Sign-in address</dt>
        <dd className="break-all font-mono text-sm text-white">{signIn}</dd>
        <dt className="text-sm text-emerald-200/70">Username</dt>
        <dd className="font-mono text-sm text-white">{credentials.username}</dd>
        <dt className="text-sm text-emerald-200/70">One-time password</dt>
        <dd><span className="select-all rounded bg-slate-950/70 px-2 py-1 font-mono text-base tracking-wide text-white">{credentials.password}</span></dd>
      </dl>
      <button type="button" onClick={() => void copy()} className={`${BUTTON} mt-4`}>
        {copied ? <Check className="h-4 w-4 text-emerald-300" /> : <Copy className="h-4 w-4" />}{copied ? 'Copied' : 'Copy sign-in details'}
      </button>
    </section>
  );
}

/** Mirrors the server's password rules so the admin sees problems before submitting. */
function passwordProblem(password: string, username: string) {
  if (password.length < 10) return 'At least 10 characters';
  if (username && password.toLowerCase().includes(username.toLowerCase())) return 'Must not contain the username';
  const kinds = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((pattern) => pattern.test(password)).length;
  if (kinds < 3) return 'Use at least three of: lowercase, uppercase, numbers, symbols';
  return '';
}

// Same alphabet as the server generator: no 0/O, 1/l/I, so it is easy to read out and type.
const PASSWORD_SETS = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '@#%+=?!'];
function randomIndex(max: number) {
  const limit = Math.floor(0x100000000 / max) * max; // reject the tail so every index is equally likely
  const buffer = new Uint32Array(1);
  do crypto.getRandomValues(buffer); while (buffer[0] >= limit);
  return buffer[0] % max;
}
function generatePassword(length = 14) {
  const all = PASSWORD_SETS.join('');
  const chars = PASSWORD_SETS.map((set) => set[randomIndex(set.length)]);
  while (chars.length < length) chars.push(all[randomIndex(all.length)]);
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

/** Password box with Generate and Copy. The value is a one-time password the user replaces at first sign-in. */
function PasswordField({ value, onChange, username, disabled }: { value: string; onChange: (value: string) => void; username: string; disabled?: boolean }) {
  const [visible, setVisible] = useState(true);
  const [copied, setCopied] = useState(false);
  const problem = value ? passwordProblem(value, username) : '';
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };
  return (
    <div className="block text-sm text-slate-400">
      <span>Password</span>
      <div className="mt-1 flex gap-2">
        <div className="relative flex-1">
          <input type={visible ? 'text' : 'password'} value={value} onChange={(event) => onChange(event.target.value)} maxLength={200} autoComplete="new-password" spellCheck={false} required disabled={disabled} className={`${FIELD} mt-0 pr-10 font-mono tracking-wide`} placeholder="Type one or click Generate" aria-label="Password" />
          <button type="button" onClick={() => setVisible((current) => !current)} className="absolute inset-y-0 right-0 flex w-10 items-center justify-center text-slate-400 hover:text-white" aria-label={visible ? 'Hide password' : 'Show password'}>
            {visible ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
          </button>
        </div>
        <button type="button" onClick={() => { onChange(generatePassword()); setVisible(true); }} disabled={disabled} className={BUTTON} title="Fill in a strong random password"><RefreshCw className="h-4 w-4" />Generate</button>
        <button type="button" onClick={() => void copy()} disabled={disabled || !value} className={BUTTON} title="Copy the password">{copied ? <Check className="h-4 w-4 text-emerald-300" /> : <Copy className="h-4 w-4" />}{copied ? 'Copied' : 'Copy'}</button>
      </div>
      <span className={`mt-1 block text-xs ${problem ? 'text-amber-300' : 'text-slate-500'}`}>{problem || '10+ characters, three of: lowercase, uppercase, numbers, symbols. The user must choose their own password at first sign-in — nobody can see that one.'}</span>
    </div>
  );
}

const passwordInvalid = (password: string, username: string) => Boolean(passwordProblem(password, username));

/** Every module split by what the role may do with it, for the confirmation popup. */
function accessSummary(permissions: Permissions) {
  const groups = { edit: [] as string[], view: [] as string[], none: [] as string[] };
  for (const module of MODULES) {
    const level = permissions[module.key] ?? 'none';
    groups[level === 'edit' ? 'edit' : level === 'view' ? 'view' : 'none'].push(module.label);
  }
  return groups;
}

function AccessList({ title, hint, items, className }: { title: string; hint: string; items: string[]; className: string }) {
  if (!items.length) return null;
  return (
    <div>
      <div className="text-xs font-medium uppercase tracking-wide text-slate-500">
        {title} <span className="normal-case text-slate-600">— {hint}</span>
      </div>
      <div className="mt-1.5 flex flex-wrap gap-1">
        {items.map((label) => <span key={label} className={`rounded border px-1.5 py-0.5 text-xs ${className}`}>{label}</span>)}
      </div>
    </div>
  );
}

/**
 * Shown before a role is saved: what the person will be able to open and change. Roles are edited
 * on another tab, so this is the one moment the full effect of the choice is visible.
 */
function RoleAccessSummary({ role }: { role: Role }) {
  const { edit, view, none } = accessSummary(role.permissions);
  return (
    // Capped: a role with every module listed would otherwise push the dialog past the viewport.
    <div className="max-h-[55vh] space-y-3 overflow-y-auto pr-1">
      {role.description ? <p className="text-slate-300">{role.description}</p> : null}
      {role.id === ADMIN_ROLE ? (
        <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-200">
          Administrators can do everything, including creating accounts, changing roles and editing platform settings.
        </p>
      ) : null}
      <AccessList title="Can change" hint="open and edit" items={edit} className="border-brand-500/30 bg-brand-500/10 text-brand-200" />
      <AccessList title="Can view" hint="read only" items={view} className="border-sky-500/25 bg-sky-500/10 text-sky-200" />
      <AccessList title="No access" hint="hidden from the sidebar" items={none} className="border-white/10 bg-white/[0.03] text-slate-500" />
      <p className="text-xs text-slate-500">Change what a role can reach on the Roles tab; that applies to everyone with the role.</p>
    </div>
  );
}

/** The popup. Returns false when the admin backs out, so the save is abandoned. */
function confirmRole({ role, title, confirmLabel }: { role: Role; title: string; confirmLabel: string }) {
  return confirmDialog({
    title,
    message: <RoleAccessSummary role={role} />,
    confirmLabel,
    tone: role.id === ADMIN_ROLE ? 'warning' : 'info'
  });
}

function RoleSelect({ roles, value, onChange, disabled }: { roles: Role[]; value: string; onChange: (id: string) => void; disabled?: boolean }) {
  const selected = roles.find((role) => role.id === value);
  return (
    <>
      <select value={value} onChange={(event) => onChange(event.target.value)} disabled={disabled} className={FIELD} required>
        <option value="" disabled>Choose a role…</option>
        {roles.map((role) => <option key={role.id} value={role.id}>{role.name}</option>)}
      </select>
      {selected?.description ? <span className="mt-1 block text-xs text-slate-500">{selected.description}</span> : null}
    </>
  );
}

function AddUserForm({ roles, onCreated, onCancel }: { roles: Role[]; onCreated: (credentials: Credentials) => void; onCancel: () => void }) {
  const [name, setName] = useState('');
  const [username, setUsername] = useState('');
  const [touched, setTouched] = useState(false);
  const [email, setEmail] = useState('');
  const [roleId, setRoleId] = useState(roles.find((role) => role.id === 'read-only')?.id ?? '');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    const role = roles.find((item) => item.id === roleId);
    if (role && !(await confirmRole({ role, title: `Create ${name || username} as ${role.name}?`, confirmLabel: 'Create user' }))) return;
    setBusy(true);
    setError('');
    try {
      const payload = await call<{ user: User; password: string }>('/api/users', 'POST', { name, username, email, roleId, password });
      onCreated({ kind: 'created', username: payload.user.username, name: payload.user.name, password: payload.password });
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Request failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={(event) => void submit(event)} className={PANEL}>
      <h2 className="text-base font-semibold text-white">New user</h2>
      <p className="mt-1 text-sm text-slate-400">Type a password or click Generate, copy it and give it to the user for their first sign-in.</p>
      <div className="mt-4 grid gap-4 md:grid-cols-2">
        <label className="block text-sm text-slate-400">
          Full name
          <input value={name} onChange={(event) => { setName(event.target.value); if (!touched) setUsername(suggestUsername(event.target.value)); }} maxLength={80} required autoFocus className={FIELD} />
        </label>
        <label className="block text-sm text-slate-400">
          Username
          <input value={username} onChange={(event) => { setTouched(true); setUsername(event.target.value.toLowerCase()); }} maxLength={32} required pattern="[a-z0-9][a-z0-9._\-]{1,31}" autoCapitalize="none" spellCheck={false} className={`${FIELD} font-mono`} />
          <span className="mt-1 block text-xs text-slate-500">Lowercase letters, numbers, dot, dash, underscore.</span>
        </label>
        <label className="block text-sm text-slate-400">
          Email
          <input type="email" required value={email} onChange={(event) => setEmail(event.target.value)} maxLength={254} className={FIELD} />
          <span className="mt-1 block text-xs text-slate-500">Required. Reports they email go out from this address, and replies come back to it.</span>
        </label>
        <label className="block text-sm text-slate-400">
          Role
          <RoleSelect roles={roles} value={roleId} onChange={setRoleId} />
        </label>
        <div className="md:col-span-2">
          <PasswordField value={password} onChange={setPassword} username={username} />
        </div>
      </div>
      {error ? <div role="alert" className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">{error}</div> : null}
      <div className="mt-5 flex gap-2">
        <button type="submit" disabled={busy || !name || !username || !email || !roleId || passwordInvalid(password, username)} className={PRIMARY}>{busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <UserPlus className="h-4 w-4" />}Create user</button>
        <button type="button" onClick={onCancel} className={BUTTON}>Cancel</button>
      </div>
    </form>
  );
}

function Status({ user }: { user: User }) {
  if (user.disabled) return <span className="rounded border border-slate-500/30 bg-slate-500/10 px-2 py-0.5 text-xs text-slate-300">Disabled</span>;
  if (user.mustChangePassword) return <span className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-xs text-amber-200" title="Has not chosen their own password yet">Awaiting first sign-in</span>;
  return <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-xs text-emerald-200">Active</span>;
}

function UserRow({ user, roles, isMe, editable, onDone, onCredentials }: { user: User; roles: Role[]; isMe: boolean; editable: boolean; onDone: (message: string) => void; onCredentials: (credentials: Credentials) => void }) {
  const [editing, setEditing] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [resetValue, setResetValue] = useState('');
  const [name, setName] = useState(user.name);
  const [email, setEmail] = useState(user.email);
  const [roleId, setRoleId] = useState(user.roleId);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const role = roles.find((item) => item.id === user.roleId);

  const run = async (work: () => Promise<string | void>) => {
    setBusy(true);
    setError('');
    try {
      const message = await work();
      setEditing(false);
      setResetting(false);
      setResetValue('');
      onDone(message || '');
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Request failed');
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    // Name and email changes save straight away; a different role gets the access summary first.
    const next = roles.find((item) => item.id === roleId);
    if (!isMe && next && roleId !== user.roleId) {
      const agreed = await confirmRole({
        role: next,
        title: `Give ${user.name || user.username} the ${next.name} role?`,
        confirmLabel: 'Save role'
      });
      if (!agreed) return;
    }
    await run(async () => { await call(`/api/users/${user.id}`, 'PATCH', isMe ? { name, email } : { name, email, roleId }); return `Saved ${user.username}.`; });
  };
  const toggle = () => run(async () => {
    if (!user.disabled && !(await confirmDialog({ title: `Disable ${user.name}?`, message: <>They are signed out at once and cannot sign in until enabled again. Their account and history are kept.</>, confirmLabel: 'Disable user', tone: 'warning' }))) return;
    await call(`/api/users/${user.id}`, 'PATCH', { disabled: !user.disabled });
    return `${user.username} ${user.disabled ? 'enabled' : 'disabled'}.`;
  });
  const reset = () => run(async () => {
    const payload = await call<{ user: User; password: string }>(`/api/users/${user.id}/reset`, 'POST', { password: resetValue });
    onCredentials({ kind: 'reset', username: payload.user.username, name: payload.user.name, password: payload.password });
  });
  const remove = () => run(async () => {
    if (!(await confirmDialog({ title: `Delete ${user.name}?`, message: <>The account <span className="font-mono text-slate-200">{user.username}</span> is removed permanently. This cannot be undone. Their name stays on incidents and reports they worked on.</>, confirmLabel: 'Delete account', tone: 'danger' }))) return;
    await call(`/api/users/${user.id}`, 'DELETE');
    return `Deleted ${user.username}.`;
  });

  if (resetting) {
    return (
      <tr className="border-t border-white/5 bg-white/[0.02] align-top">
        <td className="px-3 py-3" colSpan={6}>
          <div className="text-sm font-medium text-white">Reset password — {user.name} <span className="font-mono text-xs text-slate-400">({user.username})</span></div>
          <p className="mt-1 text-xs text-amber-200/80">Their current password stops working and they are signed out everywhere.</p>
          <div className="mt-3 max-w-xl">
            <PasswordField value={resetValue} onChange={setResetValue} username={user.username} disabled={busy} />
          </div>
          {error ? <div className="mt-3 text-sm text-red-300">{error}</div> : null}
          <div className="mt-3 flex gap-2">
            <button type="button" onClick={() => void reset()} disabled={busy || passwordInvalid(resetValue, user.username)} className={PRIMARY}>{busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}Reset password</button>
            <button type="button" onClick={() => { setResetting(false); setResetValue(''); setError(''); }} className={BUTTON}>Cancel</button>
          </div>
        </td>
      </tr>
    );
  }

  if (editing) {
    return (
      <tr className="border-t border-white/5 bg-white/[0.02] align-top">
        <td className="px-3 py-3" colSpan={6}>
          <div className="grid gap-3 md:grid-cols-3">
            <label className="block text-sm text-slate-400">Full name<input value={name} onChange={(event) => setName(event.target.value)} maxLength={80} className={FIELD} /></label>
            <label className="block text-sm text-slate-400">Email<input type="email" required value={email} onChange={(event) => setEmail(event.target.value)} maxLength={254} className={FIELD} /><span className="mt-1 block text-xs text-slate-500">Required — used as the sender / reply-to when they email a report.</span></label>
            <label className="block text-sm text-slate-400">Role<RoleSelect roles={roles} value={roleId} onChange={setRoleId} disabled={isMe} />{isMe ? <span className="mt-1 block text-xs text-amber-300/80">You cannot change your own role — ask another administrator.</span> : null}</label>
          </div>
          {error ? <div className="mt-3 text-sm text-red-300">{error}</div> : null}
          <div className="mt-3 flex gap-2">
            <button type="button" onClick={() => void save()} disabled={busy || !name || !email} className={PRIMARY}>{busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}Save</button>
            <button type="button" onClick={() => { setEditing(false); setName(user.name); setEmail(user.email); setRoleId(user.roleId); setError(''); }} className={BUTTON}>Cancel</button>
          </div>
        </td>
      </tr>
    );
  }

  return (
    <tr className={`border-t border-white/5 align-top ${user.disabled ? 'opacity-60' : ''}`}>
      <td className="px-3 py-3">
        <div className="font-medium text-white">{user.name}{isMe ? <span className="ml-2 rounded bg-brand-500/20 px-1.5 py-0.5 text-xs font-normal text-brand-200">you</span> : null}</div>
        <div className="font-mono text-xs text-slate-400">{user.username}</div>
        {user.email ? <div className="text-xs text-slate-500">{user.email}</div> : null}
      </td>
      <td className="px-3 py-3 text-sm text-slate-200">{role?.name ?? <span className="text-red-300">Missing role</span>}</td>
      <td className="px-3 py-3"><Status user={user} /></td>
      <td className="px-3 py-3 text-sm text-slate-400">{when(user.lastLoginAt)}</td>
      <td className="px-3 py-3 text-sm text-slate-400">{when(user.createdAt)}<div className="text-xs text-slate-600">by {user.createdBy}</div></td>
      <td className="px-3 py-3">
        {editable ? (
          <div className="flex justify-end gap-1.5">
            <button type="button" onClick={() => setEditing(true)} disabled={busy} className={ICON_BUTTON} title={isMe ? 'Edit your name or email' : 'Edit name, email or role'} aria-label={`Edit ${user.username}`}><Pencil className="h-4 w-4" /></button>
            <button type="button" onClick={() => { setEditing(false); setResetValue(generatePassword()); setResetting(true); }} disabled={busy || isMe} className={ICON_BUTTON} title={isMe ? 'Change your own password from your Account page' : 'Reset password'} aria-label={`Reset password of ${user.username}`}><KeyRound className="h-4 w-4" /></button>
            <button type="button" onClick={() => void toggle()} disabled={busy || isMe} className={ICON_BUTTON} title={isMe ? 'You cannot disable yourself' : user.disabled ? 'Enable' : 'Disable'} aria-label={`${user.disabled ? 'Enable' : 'Disable'} ${user.username}`}>
              {user.disabled ? <UserCheck className="h-4 w-4" /> : <UserX className="h-4 w-4" />}
            </button>
            <button type="button" onClick={() => void remove()} disabled={busy || isMe} className={`${ICON_BUTTON} hover:text-red-300`} title={isMe ? 'You cannot delete yourself' : 'Delete'} aria-label={`Delete ${user.username}`}><Trash2 className="h-4 w-4" /></button>
          </div>
        ) : null}
        {error ? <div className="mt-1 max-w-[16rem] text-right text-xs text-red-300">{error}</div> : null}
      </td>
    </tr>
  );
}

function UsersTab({ users, roles, meId, editable, reload }: { users: User[]; roles: Role[]; meId: string; editable: boolean; reload: () => Promise<void> }) {
  const [adding, setAdding] = useState(false);
  const [credentials, setCredentials] = useState<Credentials | null>(null);
  const [notice, setNotice] = useState('');

  const sorted = useMemo(() => [...users].sort((a, b) => Number(a.disabled) - Number(b.disabled) || a.name.localeCompare(b.name)), [users]);

  return (
    <div className="space-y-4">
      {credentials ? <CredentialsCard credentials={credentials} onClose={() => setCredentials(null)} /> : null}
      {adding ? (
        <AddUserForm roles={roles} onCancel={() => setAdding(false)} onCreated={(created) => { setAdding(false); setCredentials(created); void reload(); }} />
      ) : editable ? (
        <div className="flex items-center gap-3">
          <button type="button" onClick={() => { setAdding(true); setCredentials(null); }} className={PRIMARY}><Plus className="h-4 w-4" />Add user</button>
          {notice ? <span className="text-sm text-emerald-300">{notice}</span> : null}
        </div>
      ) : null}

      <div className="overflow-x-auto rounded-lg border border-white/10 bg-surface/90 shadow-panel">
        <table className="w-full min-w-[820px] text-left">
          <thead className="text-xs uppercase tracking-wide text-slate-500">
            <tr>
              <th className="px-3 py-2.5 font-medium">User</th>
              <th className="px-3 py-2.5 font-medium">Role</th>
              <th className="px-3 py-2.5 font-medium">Status</th>
              <th className="px-3 py-2.5 font-medium">Last sign-in</th>
              <th className="px-3 py-2.5 font-medium">Created</th>
              <th className="px-3 py-2.5 text-right font-medium">{editable ? 'Actions' : ''}</th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((user) => (
              <UserRow
                key={`${user.id}:${user.roleId}:${user.name}:${user.email}:${user.disabled}`}
                user={user}
                roles={roles}
                isMe={user.id === meId}
                editable={editable}
                onCredentials={(next) => { setCredentials(next); setNotice(''); void reload(); }}
                onDone={(message) => { if (message) setNotice(message); void reload(); }}
              />
            ))}
            {!sorted.length ? <tr><td colSpan={6} className="px-3 py-6 text-center text-sm text-slate-500">No users yet.</td></tr> : null}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// --- Roles --------------------------------------------------------------------------------------

type Draft = { id: string | null; name: string; description: string; permissions: Permissions };

const GROUPS = Array.from(new Set(MODULES.map((item) => item.group)));
const LEVEL_LABEL: Record<Access, string> = { none: 'No access', view: 'View', edit: 'View & change' };

function LevelPicker({ value, onChange, editable, disabled, label }: { value: Access; onChange: (level: Access) => void; editable: boolean; disabled: boolean; label: string }) {
  // Read-only pages have nothing to change, so "View" already means full access there.
  const levels = editable ? ACCESS_LEVELS : (['none', 'view'] as const);
  return (
    <div className="flex items-center gap-2">
      {!editable ? <span className="hidden text-xs text-slate-500 sm:inline" title="This page only shows data; View is full access">read-only page</span> : null}
      <div className="inline-flex rounded-md border border-white/10 bg-slate-950/50 p-0.5" role="radiogroup" aria-label={label}>
        {levels.map((level) => {
          const active = value === level;
          const tone = level === 'none' ? 'bg-slate-600/40 text-white' : level === 'view' ? 'bg-sky-500/25 text-sky-100' : 'bg-emerald-500/25 text-emerald-100';
          return (
            <button
              key={level}
              type="button"
              role="radio"
              aria-checked={active}
              disabled={disabled}
              onClick={() => onChange(level)}
              className={`rounded px-2.5 py-1 text-xs transition ${active ? tone : 'text-slate-400 hover:text-slate-200'} disabled:cursor-not-allowed`}
            >
              {LEVEL_LABEL[level]}
            </button>
          );
        })}
      </div>
    </div>
  );
}

function RolesTab({ users, roles, editable, reload }: { users: User[]; roles: Role[]; editable: boolean; reload: () => Promise<void> }) {
  const [selected, setSelected] = useState<string | null>(roles[0]?.id ?? null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);

  const counts = useMemo(() => Object.fromEntries(roles.map((role) => [role.id, users.filter((user) => user.roleId === role.id).length])), [roles, users]);
  const current = roles.find((role) => role.id === selected) ?? null;

  useEffect(() => {
    if (current) setDraft({ id: current.id, name: current.name, description: current.description, permissions: { ...current.permissions } });
    // Re-sync only when switching roles or after a save (updatedAt changes).
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [current?.id, current?.updatedAt]);

  const locked = draft?.id === ADMIN_ROLE || !editable;
  const dirty = Boolean(draft && (!draft.id || !current || draft.name !== current.name || draft.description !== current.description || MODULES.some((item) => draft.permissions[item.key] !== current.permissions[item.key])));

  const startNew = (from?: Role) => {
    setSelected(null);
    setMessage(null);
    setDraft({ id: null, name: from ? `${from.name} (copy)` : '', description: from?.description ?? '', permissions: from ? { ...from.permissions } : { ...fullPermissions('none'), overview: 'view' } });
  };

  const setLevel = (key: ModuleKey, level: Access) => setDraft((value) => (value ? { ...value, permissions: { ...value.permissions, [key]: level } } : value));
  const setAll = (level: Access) => setDraft((value) => (value ? { ...value, permissions: Object.fromEntries(MODULES.map((item) => [item.key, level === 'edit' && !item.editable ? 'view' : level])) as Permissions } : value));

  const save = async () => {
    if (!draft) return;
    setBusy(true);
    setMessage(null);
    try {
      const body = { name: draft.name, description: draft.description, permissions: draft.permissions };
      const payload = draft.id ? await call<{ role: Role }>(`/api/roles/${draft.id}`, 'PUT', body) : await call<{ role: Role }>('/api/roles', 'POST', body);
      setSelected(payload.role.id);
      setMessage({ tone: 'ok', text: draft.id ? 'Role saved. Users with this role get the new access on their next page load.' : 'Role created.' });
      await reload();
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Request failed' });
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    if (!draft?.id || !(await confirmDialog({ title: `Delete the role "${draft.name}"?`, message: 'This cannot be undone.', confirmLabel: 'Delete role', tone: 'danger' }))) return;
    setBusy(true);
    setMessage(null);
    try {
      await call(`/api/roles/${draft.id}`, 'DELETE');
      setSelected(roles.find((role) => role.id !== draft.id)?.id ?? null);
      await reload();
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Request failed' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid gap-5 lg:grid-cols-[18rem_minmax(0,1fr)]">
      <aside className="space-y-2">
        {editable ? <button type="button" onClick={() => startNew()} className={`${PRIMARY} w-full justify-center`}><Plus className="h-4 w-4" />New role</button> : null}
        {/* The list arrives in ladder order from the server: intern at the top, platform owner at
            the bottom, then anything you made yourself. */}
        <p className="px-1 pt-1 text-xs font-medium uppercase tracking-wide text-slate-500">The ladder</p>
        <ul className="space-y-1.5">
          {roles.map((role, index) => {
            const custom = !role.builtin;
            return (
              <li key={role.id}>
                {custom && roles[index - 1]?.builtin ? (
                  <p className="px-1 pb-1 pt-3 text-xs font-medium uppercase tracking-wide text-slate-500">Your own roles</p>
                ) : null}
                <button
                  type="button"
                  onClick={() => { setSelected(role.id); setMessage(null); }}
                  aria-current={selected === role.id ? 'true' : undefined}
                  className={`w-full rounded-md border px-3 py-2.5 text-left transition ${selected === role.id ? 'border-brand-500/50 bg-brand-500/10' : 'border-white/10 bg-white/[0.02] hover:bg-white/[0.05]'}`}
                >
                  <div className="flex items-center gap-2">
                    {role.builtin ? (
                      <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-white/10 bg-white/[0.04] text-[11px] tabular-nums text-slate-400">{index + 1}</span>
                    ) : null}
                    <span className="min-w-0 flex-1 truncate text-sm font-medium text-white">{role.name}</span>
                    {role.id === ADMIN_ROLE ? <Lock className="h-3.5 w-3.5 shrink-0 text-slate-500" /> : null}
                  </div>
                  <div className={`mt-0.5 text-xs text-slate-500 ${role.builtin ? 'pl-7' : ''}`}>{counts[role.id] ?? 0} user{counts[role.id] === 1 ? '' : 's'}{role.builtin ? ' · built-in' : ' · custom'}</div>
                </button>
              </li>
            );
          })}
        </ul>
      </aside>

      {draft ? (
        <section className={PANEL}>
          <div className="flex flex-wrap items-start justify-between gap-3">
            <h2 className="flex items-center gap-2 text-base font-semibold text-white">
              <ShieldCheck className="h-5 w-5 text-brand-300" />{draft.id ? draft.name || 'Role' : 'New role'}
            </h2>
            {draft.id && editable ? (
              <div className="flex gap-2">
                <button type="button" onClick={() => current && startNew(current)} className={BUTTON}><Copy className="h-4 w-4" />Duplicate</button>
                {draft.id !== ADMIN_ROLE ? <button type="button" onClick={() => void remove()} disabled={busy || Boolean(counts[draft.id])} title={counts[draft.id] ? 'Move its users to another role first' : undefined} className={`${BUTTON} hover:text-red-300`}><Trash2 className="h-4 w-4" />Delete</button> : null}
              </div>
            ) : null}
          </div>

          {draft.id === ADMIN_ROLE ? (
            <p className="mt-3 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-400"><Lock className="mr-1.5 inline h-4 w-4" />The Administrator role always has full access and cannot be changed, so there is always someone who can manage users.</p>
          ) : null}

          <div className="mt-4 grid gap-4 md:grid-cols-2">
            <label className="block text-sm text-slate-400">Role name<input value={draft.name} onChange={(event) => setDraft({ ...draft, name: event.target.value })} maxLength={60} disabled={locked} className={FIELD} /></label>
            <label className="block text-sm text-slate-400">Description<input value={draft.description} onChange={(event) => setDraft({ ...draft, description: event.target.value })} maxLength={200} disabled={locked} placeholder="Who this role is for" className={FIELD} /></label>
          </div>

          <div className="mt-6 flex flex-wrap items-end justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-white">What this role can do</h3>
              <p className="mt-0.5 text-xs text-slate-500"><strong className="text-slate-400">View</strong> opens the page and reads data. <strong className="text-slate-400">View &amp; change</strong> also creates, edits, sends or deletes. <strong className="text-slate-400">No access</strong> hides it from the sidebar. Read-only pages only show data, so View is full access there.</p>
            </div>
            {!locked ? (
              <div className="flex gap-1.5 text-xs">
                <span className="self-center text-slate-500">Set all:</span>
                {ACCESS_LEVELS.map((level) => <button key={level} type="button" onClick={() => setAll(level)} className="rounded border border-white/10 px-2 py-1 text-slate-300 hover:bg-white/[0.06]">{LEVEL_LABEL[level]}</button>)}
              </div>
            ) : null}
          </div>

          <div className="mt-3 divide-y divide-white/5 rounded-md border border-white/10">
            {GROUPS.map((group) => (
              <div key={group} className="px-3 py-2">
                <div className="pb-1 pt-1 text-xs font-semibold uppercase tracking-wide text-slate-500">{group}</div>
                {MODULES.filter((item) => item.group === group).map((item) => (
                  <div key={item.key} className="flex flex-wrap items-center justify-between gap-2 py-1.5">
                    <span className="text-sm text-slate-200">{item.label}</span>
                    <LevelPicker value={draft.permissions[item.key]} onChange={(level) => setLevel(item.key, level)} editable={item.editable} disabled={locked} label={`${item.label} access`} />
                  </div>
                ))}
              </div>
            ))}
          </div>

          {!locked ? (
            <div className="mt-5 flex flex-wrap items-center gap-3">
              <button type="button" onClick={() => void save()} disabled={busy || !dirty || !draft.name.trim()} className={PRIMARY}>{busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}{draft.id ? 'Save role' : 'Create role'}</button>
              {!draft.id ? <button type="button" onClick={() => { const first = roles[0]; setSelected(first?.id ?? null); setDraft(first ? { id: first.id, name: first.name, description: first.description, permissions: { ...first.permissions } } : null); setMessage(null); }} className={BUTTON}>Cancel</button> : null}
            </div>
          ) : null}
          {message ? <div className={`mt-3 text-sm ${message.tone === 'ok' ? 'text-emerald-300' : 'text-red-300'}`}>{message.text}</div> : null}
        </section>
      ) : null}
    </div>
  );
}
