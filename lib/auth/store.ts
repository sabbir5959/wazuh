import { randomBytes, randomInt, randomUUID, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import { mkdir, readFile, rename, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { can, cleanPermissions, fullPermissions, type ModuleKey, type Permissions } from './modules';

// Dashboard user accounts and roles, stored as JSON in INCIDENTS_DATA_DIR/auth.json next to the
// other stores. Passwords are kept only as scrypt hashes: nobody (admins included) can read one
// back; an admin can only reset it (to a generated or admin-typed one-time password).

const scrypt = promisify(scryptCb) as (password: string, salt: Buffer, keylen: number, options: { N: number; r: number; p: number; maxmem: number }) => Promise<Buffer>;
const SCRYPT = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const KEYLEN = 64;

export class AuthInputError extends Error {}
export class AuthNotFoundError extends Error {}

export const ADMIN_ROLE_ID = 'administrator';
export const MIN_PASSWORD = 10;

export type Role = {
  id: string;
  name: string;
  description: string;
  builtin: boolean;
  permissions: Permissions;
  updatedAt: string;
  /** Where the role sits on the ladder, lowest first. Roles you create yourself sort after these. */
  rank: number;
};

export type User = {
  id: string;
  username: string;
  name: string;
  email: string;
  roleId: string;
  passwordHash: string;
  /** Set for new and reset accounts: the user must choose their own password first. */
  mustChangePassword: boolean;
  disabled: boolean;
  /** Bumped on password change/reset or disable, which signs the user out everywhere. */
  sessionVersion: number;
  createdAt: string;
  createdBy: string;
  lastLoginAt: string | null;
  passwordChangedAt: string | null;
};

export type PublicUser = Omit<User, 'passwordHash' | 'sessionVersion'>;

type StoreFile = { users: User[]; roles: Role[] };

function dataDir() {
  return process.env.INCIDENTS_DATA_DIR?.trim() || path.join(process.cwd(), 'data');
}
const storePath = () => path.join(dataDir(), 'auth.json');

// --- Default roles ------------------------------------------------------------------------------

// The seats a SOC actually has, lowest to highest. Each one is a real job, not a permission bundle:
// a new joiner starts at the bottom and is moved up as they are trusted with more.
//
// Permissions are listed in full rather than inherited from a permissive base, so adding a new
// module never silently grants it to everyone — a module nobody names stays "none". Threat Hunter
// and Detection Engineer are specialist tracks beside L3, not steps above it; Administrator is the
// platform owner rather than a rank.

/** The monitoring surfaces every SOC seat above intern can read. */
const SOC_READ: ModuleKey[] = [
  'overview', 'logs', 'threatHunting', 'investigations', 'network', 'agents',
  // Reading the ruleset is part of triage: "what does rule 31151 actually match?"
  'vulnerabilities', 'malware', 'fim', 'mitre', 'threatIntel', 'analysis', 'ruleset'
];

const at = (level: 'view' | 'edit', ...modules: ModuleKey[]) =>
  Object.fromEntries(modules.map((key) => [key, level])) as Partial<Permissions>;

function role(id: string, rank: number, name: string, description: string, grants: Partial<Permissions>): Role {
  // cleanPermissions fills every module this role did not name with "none" and caps a module that
  // has nothing to change at "view", so a typo can only ever remove access, never add it.
  return { id, rank, name, description, builtin: true, permissions: cleanPermissions(grants), updatedAt: new Date(0).toISOString() };
}

export function defaultRoles(): Role[] {
  return [
    role('read-only', 10, 'SOC Intern / Trainee',
      'Shadowing the shift. Reads dashboards, logs and detections to learn the environment. No incidents, no response, no settings.',
      at('view', 'overview', 'logs', 'mitre', 'vulnerabilities', 'malware', 'fim')),

    role('soc-analyst-l1', 20, 'SOC Analyst L1 — Triage',
      'Watches the alert queue. Opens incidents, does first triage, and escalates anything real to L2. Writes escalation reports.',
      { ...at('view', ...SOC_READ), ...at('edit', 'incidents', 'reports') }),

    role('soc-analyst-l2', 30, 'SOC Analyst L2 — Investigation',
      'Takes what L1 escalates and investigates it properly: hunting, pivots, compliance and hardening evidence. Sees response actions but does not run them.',
      { ...at('view', ...SOC_READ), ...at('edit', 'incidents', 'reports'), ...at('view', 'response', 'notifications', 'compliance', 'sca') }),

    role('soc-analyst-l3', 40, 'SOC Analyst L3 — Incident Response',
      'Owns major incidents end to end and runs containment on the estate. The first seat that can act on a machine, not just report on it.',
      { ...at('view', ...SOC_READ), ...at('edit', 'incidents', 'reports', 'response'), ...at('view', 'notifications', 'compliance', 'sca') }),

    role('threat-hunter', 50, 'Threat Hunter',
      'Specialist track beside L3. Hunts proactively across every data source and writes up what they find. Reads incidents rather than working them.',
      { ...at('view', ...SOC_READ), ...at('edit', 'reports'), ...at('view', 'incidents', 'sca') }),

    role('detection-engineer', 60, 'Detection Engineer',
      'Specialist track beside L3. Tunes rules and decoders, cuts the noise L1 is drowning in, and keeps the Wazuh platform itself healthy.',
      { ...at('view', ...SOC_READ), ...at('edit', 'management', 'notifications', 'ruleset'), ...at('view', 'incidents', 'reports', 'compliance', 'sca') }),

    role('soc-manager', 70, 'SOC Manager / Shift Lead',
      'Runs the shift: assigns work, approves escalations, signs off reports, and reads the audit trail to see who did what. Cannot create or change accounts.',
      { ...at('view', ...SOC_READ), ...at('edit', 'incidents', 'response', 'notifications', 'reports'), ...at('view', 'compliance', 'sca', 'management', 'audit') }),

    role('ciso', 80, 'Head of Security / CISO',
      'Oversight, not operations. Reads everything — incidents, compliance evidence, hardening, the audit trail and who holds which role — and sends reports. Changes nothing in the SOC.',
      { ...at('view', ...SOC_READ), ...at('edit', 'reports'), ...at('view', 'incidents', 'response', 'notifications', 'compliance', 'sca', 'management', 'audit', 'users') }),

    {
      id: ADMIN_ROLE_ID,
      rank: 90,
      name: 'Administrator',
      description: 'Platform owner: full access, including accounts and roles. Not a SOC rank — give it to whoever runs this dashboard, and keep it to as few people as possible.',
      builtin: true,
      permissions: fullPermissions('edit'),
      updatedAt: new Date(0).toISOString()
    }
  ];
}

/** Lowest rank first; anything without one (a role you made yourself) sorts after the ladder. */
export const byRank = (a: Role, b: Role) => (a.rank ?? 1000) - (b.rank ?? 1000) || a.name.localeCompare(b.name);

/**
 * Brings an existing auth.json up to date with the ladder above. Built-in roles that are missing are
 * added; ones still exactly as they shipped are refreshed. A built-in someone has edited is left
 * alone — their tuning is a decision, and silently reverting it would be worse than being out of
 * date. Custom roles are never touched, and no user's roleId ever changes.
 */
export async function syncBuiltinRoles(): Promise<{ added: string[]; refreshed: string[]; kept: string[] }> {
  const untouched = (role: Role) => Date.parse(role.updatedAt) === 0;
  const result = { added: [] as string[], refreshed: [] as string[], kept: [] as string[] };

  await withStore((store) => {
    let nextRank = 100;
    for (const fresh of defaultRoles()) {
      const existing = store.roles.find((item) => item.id === fresh.id);
      if (!existing) {
        store.roles.push(fresh);
        result.added.push(fresh.name);
      } else if (existing.id === ADMIN_ROLE_ID || untouched(existing)) {
        // The Administrator role is always the full set, so there is nothing of anyone's to lose.
        Object.assign(existing, fresh);
        result.refreshed.push(fresh.name);
      } else {
        // Keep their version, but still give it a place in the order.
        existing.rank ??= fresh.rank;
        existing.builtin = true;
        result.kept.push(existing.name);
      }
    }
    // Roles someone created themselves sit after the ladder, keeping the order they are in now.
    store.roles.sort(byRank);
    store.roles.filter((item) => !item.builtin).forEach((item) => { item.rank = nextRank; nextRank += 10; });
    store.roles.sort(byRank);
  });

  return result;
}

// --- File access --------------------------------------------------------------------------------

// Reads are cached by file modification time, since the middleware reads the store on every request.
const shared = globalThis as typeof globalThis & { __authQueue?: Promise<unknown>; __authCache?: { mtimeMs: number; store: StoreFile } };

async function readStore(): Promise<StoreFile> {
  let mtimeMs: number;
  try {
    mtimeMs = (await stat(storePath())).mtimeMs;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { users: [], roles: defaultRoles() };
    throw error;
  }
  if (shared.__authCache?.mtimeMs === mtimeMs) return structuredClone(shared.__authCache.store);
  // A damaged file throws instead of being treated as empty, so a later write cannot wipe accounts.
  const parsed = JSON.parse(await readFile(storePath(), 'utf8')) as StoreFile;
  if (!Array.isArray(parsed.users) || !Array.isArray(parsed.roles)) throw new Error('Auth store is malformed');
  // Files written before roles were ordered carry no rank; the ladder's own order fills it in, and
  // anything unknown sorts after it. syncBuiltinRoles() writes the value back on the next start.
  const ladder = new Map(defaultRoles().map((item) => [item.id, item.rank]));
  parsed.roles = parsed.roles.map((item) => ({
    ...item,
    rank: typeof item.rank === 'number' ? item.rank : ladder.get(item.id) ?? 1000,
    permissions: item.id === ADMIN_ROLE_ID ? fullPermissions('edit') : cleanPermissions(item.permissions)
  }));
  shared.__authCache = { mtimeMs, store: parsed };
  return structuredClone(parsed);
}

async function writeStore(store: StoreFile) {
  const file = storePath();
  await mkdir(path.dirname(file), { recursive: true });
  const temp = `${file}.${randomUUID()}.tmp`;
  // Owner-only: the file holds password hashes.
  await writeFile(temp, JSON.stringify(store, null, 2), { encoding: 'utf8', mode: 0o600 });
  await rename(temp, file);
}

function withStore<T>(work: (store: StoreFile) => T | Promise<T>): Promise<T> {
  const run = (shared.__authQueue ?? Promise.resolve()).then(async () => {
    const store = await readStore();
    const result = await work(store);
    await writeStore(store);
    return result;
  });
  shared.__authQueue = run.catch(() => undefined);
  return run;
}

// --- Passwords ----------------------------------------------------------------------------------

async function hashPassword(password: string) {
  const salt = randomBytes(16);
  const key = await scrypt(password, salt, KEYLEN, SCRYPT);
  return `scrypt$${SCRYPT.N}$${SCRYPT.r}$${SCRYPT.p}$${salt.toString('base64')}$${key.toString('base64')}`;
}

async function checkPassword(password: string, stored: string) {
  const [scheme, n, r, p, salt, key] = stored.split('$');
  if (scheme !== 'scrypt' || !salt || !key) return false;
  const expected = Buffer.from(key, 'base64');
  const actual = await scrypt(password, Buffer.from(salt, 'base64'), expected.length, { N: Number(n), r: Number(r), p: Number(p), maxmem: SCRYPT.maxmem });
  return timingSafeEqual(actual, expected);
}

// Readable and easy to type: no 0/O, 1/l/I. 14 characters from 4 groups ≈ 80 bits.
const SETS = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '@#%+=?!'];
export function generatePassword(length = 14) {
  const all = SETS.join('');
  const chars = SETS.map((set) => set[randomInt(set.length)]);
  while (chars.length < length) chars.push(all[randomInt(all.length)]);
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

function checkNewPassword(password: unknown, username: string) {
  if (typeof password !== 'string') throw new AuthInputError('Password is required');
  if (password.length < MIN_PASSWORD) throw new AuthInputError(`Password must be at least ${MIN_PASSWORD} characters`);
  if (password.length > 200) throw new AuthInputError('Password is too long');
  if (password.toLowerCase().includes(username.toLowerCase())) throw new AuthInputError('Password must not contain the username');
  const kinds = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((pattern) => pattern.test(password)).length;
  if (kinds < 3) throw new AuthInputError('Use at least three of: lowercase, uppercase, numbers, symbols');
  return password;
}

// --- Users --------------------------------------------------------------------------------------

export const publicUser = ({ passwordHash: _hash, sessionVersion: _version, ...rest }: User): PublicUser => rest;

const USERNAME = /^[a-z0-9][a-z0-9._-]{1,31}$/;

function cleanUsername(value: unknown) {
  const username = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!USERNAME.test(username)) throw new AuthInputError('Username: 2–32 characters, lowercase letters, numbers, dot, dash or underscore');
  return username;
}

function cleanName(value: unknown) {
  const name = typeof value === 'string' ? value.trim().replace(/\s+/g, ' ') : '';
  if (!name || name.length > 80) throw new AuthInputError('Full name must be 1–80 characters');
  return name;
}

/**
 * Every account needs an email address: report emails go out from the signed-in user's own address,
 * so an account without one cannot send.
 */
function cleanEmail(value: unknown) {
  const email = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!email) throw new AuthInputError('Email address is required');
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new AuthInputError('Email address is not valid');
  return email;
}

const isAdminRole = (store: StoreFile, roleId: string) => can(store.roles.find((item) => item.id === roleId)?.permissions, 'users', 'edit');
const activeAdmins = (store: StoreFile) => store.users.filter((item) => !item.disabled && isAdminRole(store, item.roleId));

function findUser(store: StoreFile, id: string) {
  const user = store.users.find((item) => item.id === id);
  if (!user) throw new AuthNotFoundError('User not found');
  return user;
}

export async function listUsers() {
  const store = await readStore();
  return store.users.map(publicUser);
}

export async function listRoles() {
  return [...(await readStore()).roles].sort(byRank);
}

/** For the session check: the user with their role's permissions, or null if unusable. */
export async function getSessionUser(id: string) {
  const store = await readStore();
  const user = store.users.find((item) => item.id === id);
  if (!user || user.disabled) return null;
  const userRole = store.roles.find((item) => item.id === user.roleId);
  return { user, role: userRole ?? null, permissions: userRole?.permissions ?? cleanPermissions({}) };
}

/**
 * Admin-typed one-time password if given, otherwise a generated one. What the admin types is taken
 * as-is: the strength rules deliberately do not apply here, because this password works only until
 * the user's first sign-in, where `checkNewPassword` does apply to the one they keep. The only limit
 * is the length cap, since `verifyLogin` refuses anything longer and the account could not sign in.
 */
function oneTimePassword(input: unknown) {
  if (input === undefined || input === null || input === '') return generatePassword();
  if (typeof input !== 'string') throw new AuthInputError('Password is required');
  if (input.length > 200) throw new AuthInputError('Password is too long');
  return input;
}

/** Creates an account with a one-time password (generated or admin-chosen), shown to the admin once. */
export async function createUser(body: Record<string, unknown>, actor: string) {
  const username = cleanUsername(body.username);
  const name = cleanName(body.name);
  const email = cleanEmail(body.email);
  const roleId = typeof body.roleId === 'string' ? body.roleId : '';
  const password = oneTimePassword(body.password);
  const passwordHash = await hashPassword(password);
  const user = await withStore((store) => {
    if (!store.roles.some((item) => item.id === roleId)) throw new AuthInputError('Choose a role');
    if (store.users.some((item) => item.username === username)) throw new AuthInputError('That username is already taken');
    const created: User = { id: randomUUID(), username, name, email, roleId, passwordHash, mustChangePassword: true, disabled: false, sessionVersion: 1, createdAt: new Date().toISOString(), createdBy: actor, lastLoginAt: null, passwordChangedAt: null };
    store.users.push(created);
    return created;
  });
  return { user: publicUser(user), password };
}

export async function updateUser(id: string, body: Record<string, unknown>, actorId: string) {
  return withStore((store) => {
    const user = findUser(store, id);
    if (body.name !== undefined) user.name = cleanName(body.name);
    if (body.email !== undefined) user.email = cleanEmail(body.email);
    if (body.roleId !== undefined) {
      if (id === actorId && body.roleId !== user.roleId) throw new AuthInputError('You cannot change your own role — ask another administrator');
      if (typeof body.roleId !== 'string' || !store.roles.some((item) => item.id === body.roleId)) throw new AuthInputError('Choose a role');
      user.roleId = body.roleId;
    }
    if (body.disabled !== undefined) {
      if (id === actorId && body.disabled) throw new AuthInputError('You cannot disable your own account');
      if (Boolean(body.disabled) !== user.disabled) user.sessionVersion += 1;
      user.disabled = Boolean(body.disabled);
    }
    if (!activeAdmins(store).length) throw new AuthInputError('At least one active user must keep the Administrator role');
    return publicUser(user);
  });
}

/** New one-time password (generated or admin-chosen); the user must change it at next sign-in and is signed out now. */
export async function resetPassword(id: string, input?: unknown) {
  const username = (await listUsers()).find((item) => item.id === id)?.username;
  if (!username) throw new AuthNotFoundError('User not found');
  const password = oneTimePassword(input);
  const passwordHash = await hashPassword(password);
  const user = await withStore((store) => {
    const target = findUser(store, id);
    target.passwordHash = passwordHash;
    target.mustChangePassword = true;
    target.sessionVersion += 1;
    target.passwordChangedAt = null;
    return publicUser(target);
  });
  return { user, password };
}

export async function deleteUser(id: string, actorId: string) {
  if (id === actorId) throw new AuthInputError('You cannot delete your own account');
  await withStore((store) => {
    findUser(store, id);
    store.users = store.users.filter((item) => item.id !== id);
    if (!activeAdmins(store).length) throw new AuthInputError('At least one active user must keep the Administrator role');
  });
}

// --- Sign-in and own password -------------------------------------------------------------------

// Spent on unknown usernames too, so response time does not reveal which usernames exist.
const DUMMY_HASH = 'scrypt$16384$8$1$AAAAAAAAAAAAAAAAAAAAAA==$' + Buffer.alloc(KEYLEN).toString('base64');

export async function verifyLogin(usernameInput: unknown, password: unknown) {
  const username = typeof usernameInput === 'string' ? usernameInput.trim().toLowerCase() : '';
  if (typeof password !== 'string' || !password || password.length > 200) return null;
  const store = await readStore();
  const user = store.users.find((item) => item.username === username);
  const ok = await checkPassword(password, user?.passwordHash ?? DUMMY_HASH);
  if (!user || !ok || user.disabled) return null;
  await withStore((current) => {
    const target = current.users.find((item) => item.id === user.id);
    if (target) target.lastLoginAt = new Date().toISOString();
  });
  return user;
}

export async function changeOwnPassword(id: string, currentPassword: unknown, nextPassword: unknown) {
  const store = await readStore();
  const user = findUser(store, id);
  if (typeof currentPassword !== 'string' || !(await checkPassword(currentPassword, user.passwordHash))) throw new AuthInputError('Current password is not correct');
  const password = checkNewPassword(nextPassword, user.username);
  if (await checkPassword(password, user.passwordHash)) throw new AuthInputError('Choose a password different from the current one');
  const passwordHash = await hashPassword(password);
  return withStore((current) => {
    const target = findUser(current, id);
    target.passwordHash = passwordHash;
    target.mustChangePassword = false;
    target.sessionVersion += 1;
    target.passwordChangedAt = new Date().toISOString();
    return target;
  });
}

// --- Roles --------------------------------------------------------------------------------------

function cleanRoleInput(body: Record<string, unknown>) {
  const name = typeof body.name === 'string' ? body.name.trim().replace(/\s+/g, ' ') : '';
  if (!name || name.length > 60) throw new AuthInputError('Role name must be 1–60 characters');
  const description = typeof body.description === 'string' ? body.description.trim().slice(0, 200) : '';
  return { name, description, permissions: cleanPermissions(body.permissions) };
}

export async function createRole(body: Record<string, unknown>) {
  const input = cleanRoleInput(body);
  return withStore((store) => {
    if (store.roles.some((item) => item.name.toLowerCase() === input.name.toLowerCase())) throw new AuthInputError('A role with that name already exists');
    // A role you make yourself sits after the built-in ladder, in the order you made them.
    const rank = Math.max(100, ...store.roles.map((item) => item.rank ?? 0)) + 10;
    const created: Role = { id: randomUUID(), ...input, builtin: false, rank, updatedAt: new Date().toISOString() };
    store.roles.push(created);
    return created;
  });
}

export async function updateRole(id: string, body: Record<string, unknown>) {
  if (id === ADMIN_ROLE_ID) throw new AuthInputError('The Administrator role always has full access and cannot be changed');
  const input = cleanRoleInput(body);
  return withStore((store) => {
    const target = store.roles.find((item) => item.id === id);
    if (!target) throw new AuthNotFoundError('Role not found');
    if (store.roles.some((item) => item.id !== id && item.name.toLowerCase() === input.name.toLowerCase())) throw new AuthInputError('A role with that name already exists');
    Object.assign(target, input, { updatedAt: new Date().toISOString() });
    if (!activeAdmins(store).length) throw new AuthInputError('At least one active user must keep access to Users & Roles');
    return target;
  });
}

export async function deleteRole(id: string) {
  if (id === ADMIN_ROLE_ID) throw new AuthInputError('The Administrator role cannot be deleted');
  await withStore((store) => {
    if (!store.roles.some((item) => item.id === id)) throw new AuthNotFoundError('Role not found');
    const users = store.users.filter((item) => item.roleId === id).length;
    if (users) throw new AuthInputError(`${users} user${users === 1 ? ' has' : 's have'} this role; move them to another role first`);
    store.roles = store.roles.filter((item) => item.id !== id);
  });
}

// --- First start --------------------------------------------------------------------------------

/**
 * With no accounts yet, creates `admin` with a generated password and prints it once to the server
 * log. AUTH_RESET_ADMIN=true does the same for an existing admin who is locked out.
 */
export async function ensureAdminAccount() {
  const reset = process.env.AUTH_RESET_ADMIN?.trim() === 'true';
  const store = await readStore();
  if (store.users.length && !reset) return;
  const password = generatePassword();
  const passwordHash = await hashPassword(password);
  await withStore((current) => {
    if (!current.roles.some((item) => item.id === ADMIN_ROLE_ID)) current.roles.unshift(defaultRoles()[0]);
    const existing = current.users.find((item) => item.username === 'admin');
    if (existing) {
      Object.assign(existing, { passwordHash, mustChangePassword: true, disabled: false, roleId: ADMIN_ROLE_ID, sessionVersion: existing.sessionVersion + 1 });
    } else if (!current.users.length || reset) {
      current.users.push({ id: randomUUID(), username: 'admin', name: 'Administrator', email: '', roleId: ADMIN_ROLE_ID, passwordHash, mustChangePassword: true, disabled: false, sessionVersion: 1, createdAt: new Date().toISOString(), createdBy: 'system', lastLoginAt: null, passwordChangedAt: null });
    }
  });
  console.log(`\n================ SOC dashboard sign-in ================\n${reset ? 'Admin password was reset.' : 'First start: an admin account was created.'}\n  username: admin\n  password: ${password}\nYou will be asked to choose a new password after signing in.\n${reset ? 'Remove AUTH_RESET_ADMIN from the environment now.\n' : ''}========================================================\n`);
}
