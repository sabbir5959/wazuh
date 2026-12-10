import { NextRequest } from 'next/server';
import { currentActor } from '@/lib/auth/actor';
import { authError, ok, readBody } from '@/lib/auth/http';
import { createUser, listRoles, listUsers } from '@/lib/auth/store';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const [users, roles] = await Promise.all([listUsers(), listRoles()]);
    return ok({ users, roles });
  } catch (error) {
    return authError(error, 'Loading users');
  }
}

/** Creates a user; the generated password is in this response only and is never stored readable. */
export async function POST(request: NextRequest) {
  try {
    const actor = await currentActor();
    const { user, password } = await createUser(await readBody(request), actor);
    console.log(`User created: ${user.username} (${user.roleId}) by ${actor}`);
    // The one-time password goes to the browser only; the record keeps the account, not the secret.
    await recordAudit({
      actor,
      category: 'users',
      action: 'user.create',
      summary: `${actor} created the account "${user.username}" with the role ${user.roleId}`,
      target: `user:${user.username}`,
      outcome: 'ok',
      detail: { role: user.roleId, email: user.email || null }
    });
    return ok({ user, password });
  } catch (error) {
    return authError(error, 'Creating the user');
  }
}
