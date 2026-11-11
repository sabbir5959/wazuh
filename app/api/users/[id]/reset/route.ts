import { NextRequest } from 'next/server';
import { currentActor } from '@/lib/auth/actor';
import { authError, ok, readBody } from '@/lib/auth/http';
import { AuthInputError, resetPassword } from '@/lib/auth/store';

export const dynamic = 'force-dynamic';

type Context = { params: Promise<{ id: string }> };

/** New one-time password — `password` in the body, or generated when empty (shown once); the user is signed out and must change it at next sign-in. */
export async function POST(request: NextRequest, { params }: Context) {
  try {
    // A JSON content type forces a CORS preflight, so another site cannot trigger a reset.
    if (!request.headers.get('content-type')?.includes('application/json')) throw new AuthInputError('Content-Type must be application/json');
    const { id } = await params;
    const { user, password } = await resetPassword(id, (await readBody(request)).password);
    console.log(`Password reset: ${user.username} by ${await currentActor()}`);
    return ok({ user, password });
  } catch (error) {
    return authError(error, 'Resetting the password');
  }
}
