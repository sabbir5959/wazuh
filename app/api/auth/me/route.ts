import { currentUserId } from '@/lib/auth/actor';
import { fail, ok } from '@/lib/auth/http';
import { getSessionUser, publicUser } from '@/lib/auth/store';

export const dynamic = 'force-dynamic';

/** The signed-in user, their role and its permissions, for the sidebar and page controls. */
export async function GET() {
  const session = await getSessionUser(await currentUserId());
  if (!session) return fail('Sign in required', 401);
  return ok({
    user: publicUser(session.user),
    role: session.role ? { id: session.role.id, name: session.role.name } : null,
    permissions: session.permissions
  });
}
