import { NextRequest } from 'next/server';
import { currentUserId } from '@/lib/auth/actor';
import { authError, ok, readBody, withSessionCookie } from '@/lib/auth/http';
import { cleanPermissions, homeFor } from '@/lib/auth/modules';
import { changeOwnPassword, getSessionUser } from '@/lib/auth/store';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

/** Changes the signed-in user's own password. Other devices are signed out; this one gets a new cookie. */
export async function POST(request: NextRequest) {
  try {
    const body = await readBody(request);
    const user = await changeOwnPassword(await currentUserId(), body.currentPassword, body.newPassword);
    const session = await getSessionUser(user.id);
    console.log(`Password changed: ${user.username}`);
    // The password itself is never in the record — only that it changed, and by whom.
    await recordAudit({
      actor: user.username,
      category: 'auth',
      action: 'auth.password',
      summary: `${user.username} changed their own password`,
      target: `user:${user.username}`,
      outcome: 'ok'
    });
    return withSessionCookie(ok({ home: homeFor(session?.permissions ?? cleanPermissions({})) }), request, user.id, user.sessionVersion);
  } catch (error) {
    return authError(error, 'Changing the password');
  }
}
