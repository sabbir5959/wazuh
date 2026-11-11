import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { getSessionUser } from './store';

// Signed session cookie: base64url({ u: userId, v: sessionVersion, exp }) + "." + HMAC-SHA256.
// Nothing secret is inside it. A password change/reset or disabling the account bumps the user's
// sessionVersion, which makes every older cookie invalid at once.
//
// The signing key is AUTH_SECRET, or a random key generated on first start and kept in the data
// directory (so sessions survive restarts and rebuilds).

export const SESSION_COOKIE = 'soc_session';
export const SESSION_HOURS = 12;

const shared = globalThis as typeof globalThis & { __authSecret?: Buffer };

async function secret() {
  if (shared.__authSecret) return shared.__authSecret;
  const fromEnv = process.env.AUTH_SECRET?.trim();
  if (fromEnv && fromEnv.length >= 32) return (shared.__authSecret = Buffer.from(fromEnv));
  const file = path.join(process.env.INCIDENTS_DATA_DIR?.trim() || path.join(process.cwd(), 'data'), 'auth-secret');
  try {
    const stored = (await readFile(file, 'utf8')).trim();
    if (stored.length >= 32) return (shared.__authSecret = Buffer.from(stored));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
  const generated = randomBytes(48).toString('base64url');
  await mkdir(path.dirname(file), { recursive: true });
  // `wx` fails if another process created it in the meantime; then use theirs.
  await writeFile(file, generated, { mode: 0o600, flag: 'wx' }).catch(async () => undefined);
  return (shared.__authSecret = Buffer.from((await readFile(file, 'utf8')).trim()));
}

const sign = async (body: string) => createHmac('sha256', await secret()).update(body).digest('base64url');

export async function createSessionToken(userId: string, sessionVersion: number) {
  const body = Buffer.from(JSON.stringify({ u: userId, v: sessionVersion, exp: Date.now() + SESSION_HOURS * 3_600_000 })).toString('base64url');
  return `${body}.${await sign(body)}`;
}

/** The signed-in user for a cookie value, or null (bad signature, expired, revoked, disabled). */
export async function readSession(token: string | undefined) {
  if (!token || token.length > 1000) return null;
  const [body, mac] = token.split('.');
  if (!body || !mac) return null;
  const expected = Buffer.from(await sign(body));
  const given = Buffer.from(mac);
  if (expected.length !== given.length || !timingSafeEqual(expected, given)) return null;
  let claims: { u?: string; v?: number; exp?: number };
  try {
    claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!claims.u || typeof claims.exp !== 'number' || claims.exp < Date.now()) return null;
  const session = await getSessionUser(claims.u);
  if (!session || session.user.sessionVersion !== claims.v) return null;
  return session;
}

/** Cookie options; `secure` follows the scheme the browser used (the app may run on plain http). */
export function cookieOptions(secure: boolean) {
  return { httpOnly: true, sameSite: 'lax' as const, secure, path: '/', maxAge: SESSION_HOURS * 3600 };
}
