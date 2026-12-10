import { NextRequest } from 'next/server';
import { currentActor } from '@/lib/auth/actor';
import { authError, ok, readBody } from '@/lib/auth/http';
import { AuthInputError, resetPassword } from '@/lib/auth/store';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

type Context = { params: Promise<{ id: string }> };

/** New one-time password — `password` in the body, or generated when empty (shown once); the user is signed out and must change it at next sign-in. */
export async function POST(request: NextRequest, { params }: Context) {
  try {
    // A JSON content type forces a CORS preflight, so another site cannot trigger a reset.
    if (!request.headers.get('content-type')?.includes('application/json')) throw new AuthInputError('Content-Type must be application/json');
    const { id } = await params;
    const { user, password } = await resetPassword(id, (await readBody(request)).password);
    const actor = await currentActor();
    console.log(`Password reset: ${user.username} by ${actor}`);
    await recordAudit({
      actor,
      category: 'users',
      action: 'user.reset',
      summary: `${actor} reset the password for "${user.username}" and signed that account out everywhere`,
      target: `user:${user.username}`,
      outcome: 'ok'
    });
    return ok({ user, password });
  } catch (error) {
    return authError(error, 'Resetting the password');
  }
}
