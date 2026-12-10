import { NextRequest } from 'next/server';
import { getSessionUser, verifyLogin } from '@/lib/auth/store';
import { cleanPermissions, homeFor } from '@/lib/auth/modules';
import { authError, fail, ok, readBody, withSessionCookie } from '@/lib/auth/http';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

// Brute-force brake: 5 wrong passwords for one username from one address lock that pair for
// 5 minutes; 30 failures from one address in 15 minutes lock the address. Kept in memory, so a
// restart clears it, which is fine for this purpose.
const PAIR_LIMIT = 5;
const PAIR_LOCK_MS = 5 * 60_000;
const IP_LIMIT = 30;
const IP_WINDOW_MS = 15 * 60_000;

type Counter = { count: number; until: number };
const shared = globalThis as typeof globalThis & { __loginFailures?: Map<string, Counter> };
const failures = (shared.__loginFailures ??= new Map());

function clientIp(request: NextRequest) {
  return request.headers.get('x-forwarded-for')?.split(',')[0].trim() || request.headers.get('x-real-ip')?.trim() || 'local';
}

function lockedFor(key: string, limit: number) {
  const entry = failures.get(key);
  if (!entry) return 0;
  if (entry.until < Date.now()) {
    failures.delete(key);
    return 0;
  }
  return entry.count >= limit ? entry.until - Date.now() : 0;
}

function recordFailure(key: string, windowMs: number) {
  const entry = failures.get(key);
  if (entry && entry.until >= Date.now()) entry.count += 1;
  else failures.set(key, { count: 1, until: Date.now() + windowMs });
  if (failures.size > 10_000) failures.clear();
}

/** Only same-site paths, so a crafted link cannot bounce the user to another site after sign-in. */
function safeNext(value: unknown) {
  return typeof value === 'string' && value.startsWith('/') && !value.startsWith('//') && !value.startsWith('/\\') && !value.startsWith('/api/') ? value : '';
}

export async function POST(request: NextRequest) {
  try {
    const body = await readBody(request);
    const username = typeof body.username === 'string' ? body.username.trim().toLowerCase().slice(0, 64) : '';
    const ip = clientIp(request);
    const pairKey = `u:${username}|${ip}`;
    const ipKey = `ip:${ip}`;
    const wait = Math.max(lockedFor(pairKey, PAIR_LIMIT), lockedFor(ipKey, IP_LIMIT));
    if (wait) {
      // Audited as denied rather than as a failed password: this attempt never reached the store.
      await recordAudit({
        actor: username || 'anonymous',
        ip,
        category: 'auth',
        action: 'auth.locked',
        summary: `Sign-in refused for "${username || 'unknown'}" — too many failed attempts from this address`,
        target: username ? `user:${username}` : null,
        outcome: 'denied',
        detail: { lockedForSeconds: Math.ceil(wait / 1000) }
      });
      return fail(`Too many failed attempts. Try again in ${Math.ceil(wait / 60_000)} minute${wait > 60_000 ? 's' : ''}.`, 429);
    }

    const user = await verifyLogin(username, body.password);
    if (!user) {
      recordFailure(pairKey, PAIR_LOCK_MS);
      recordFailure(ipKey, IP_WINDOW_MS);
      console.warn(`Failed sign-in for "${username}" from ${ip}`);
      await recordAudit({
        actor: username || 'anonymous',
        ip,
        category: 'auth',
        action: 'auth.failed',
        summary: `Failed sign-in for "${username || 'unknown'}"`,
        target: username ? `user:${username}` : null,
        outcome: 'denied'
      });
      return fail('Wrong username or password', 401);
    }
    failures.delete(pairKey);
    const session = await getSessionUser(user.id);
    const home = user.mustChangePassword ? '/account/password' : safeNext(body.next) || homeFor(session?.permissions ?? cleanPermissions({}));
    console.log(`Signed in: ${user.username} from ${ip}`);
    await recordAudit({
      actor: user.username,
      ip,
      category: 'auth',
      action: 'auth.login',
      summary: `${user.username} signed in`,
      target: `user:${user.username}`,
      outcome: 'ok',
      ...(user.mustChangePassword ? { detail: { mustChangePassword: true } } : {})
    });
    return withSessionCookie(ok({ mustChangePassword: user.mustChangePassword, home }), request, user.id, user.sessionVersion);
  } catch (error) {
    return authError(error, 'Sign-in');
  }
}
