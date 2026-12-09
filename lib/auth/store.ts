import { randomBytes, randomInt, randomUUID, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import { mkdir, readFile, rename, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { can, cleanPermissions, fullPermissions, type Permissions } from './modules';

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

export type Role = { id: string; name: string; description: string; builtin: boolean; permissions: Permissions; updatedAt: string };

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

function role(id: string, name: string, description: string, grants: Partial<Permissions>, base: 'none' | 'view' = 'view'): Role {
  return { id, name, description, builtin: true, permissions: { ...fullPermissions(base), settings: 'none', users: 'none', ...grants }, updatedAt: new Date(0).toISOString() };
}

export function defaultRoles(): Role[] {
  return [
    { id: ADMIN_ROLE_ID, name: 'Administrator', description: 'Full access, including users, roles and platform settings.', builtin: true, permissions: fullPermissions('edit'), updatedAt: new Date(0).toISOString() },
    role('soc-manager', 'SOC Manager', 'Runs the SOC: everything except managing users.', { incidents: 'edit', response: 'edit', notifications: 'edit', reports: 'edit', settings: 'edit' }),
    role('soc-analyst-l3', 'SOC Analyst L3 / Incident Responder', 'Leads incidents and response actions; sends reports and escalations.', { incidents: 'edit', response: 'edit', reports: 'edit', notifications: 'view' }),
    role('soc-analyst-l2', 'SOC Analyst L2', 'Investigates and works incidents; creates reports and escalations.', { incidents: 'edit', reports: 'edit', response: 'view', notifications: 'view' }),
    role('soc-analyst-l1', 'SOC Analyst L1', 'Triage: watches alerts, opens and updates incidents, escalates to seniors.', { incidents: 'edit', reports: 'edit', response: 'none', notifications: 'none' }),
    role('threat-hunter', 'Threat Hunter', 'Hunts across all data; read access to incidents and reports.', { incidents: 'view', reports: 'view', response: 'none', notifications: 'none' }),
    role('read-only', 'Read-only (Trainee)', 'New joiners: can look at logs and dashboards only, cannot change anything.', { overview: 'view', logs: 'view', mitre: 'view', vulnerabilities: 'view', malware: 'view', fim: 'view' }, 'none')
  ];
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
  parsed.roles = parsed.roles.map((item) => ({ ...item, permissions: item.id === ADMIN_ROLE_ID ? fullPermissions('edit') : cleanPermissions(item.permissions) }));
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
  return (await readStore()).roles;
}

/** For the session check: the user with their role's permissions, or null if unusable. */
export async function getSessionUser(id: string) {
  const store = await readStore();
  const user = store.users.find((item) => item.id === id);
  if (!user || user.disabled) return null;
  const userRole = store.roles.find((item) => item.id === user.roleId);
  return { user, role: userRole ?? null, permissions: userRole?.permissions ?? cleanPermissions({}) };
}

/** Admin-typed one-time password if given (checked like any password), otherwise a generated one. */
function oneTimePassword(input: unknown, username: string) {
  if (input === undefined || input === null || input === '') return generatePassword();
  return checkNewPassword(input, username);
}

/** Creates an account with a one-time password (generated or admin-chosen), shown to the admin once. */
export async function createUser(body: Record<string, unknown>, actor: string) {
  const username = cleanUsername(body.username);
  const name = cleanName(body.name);
  const email = cleanEmail(body.email);
  const roleId = typeof body.roleId === 'string' ? body.roleId : '';
  const password = oneTimePassword(body.password, username);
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
  const password = oneTimePassword(input, username);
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
    const created: Role = { id: randomUUID(), ...input, builtin: false, updatedAt: new Date().toISOString() };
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
