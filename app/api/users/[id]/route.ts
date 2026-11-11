import { NextRequest } from 'next/server';
import { currentActor, currentUserId } from '@/lib/auth/actor';
import { authError, ok, readBody } from '@/lib/auth/http';
import { deleteUser, updateUser } from '@/lib/auth/store';

export const dynamic = 'force-dynamic';

type Context = { params: Promise<{ id: string }> };

/** Name, email, role or disabled. Passwords are only changed through reset. */
export async function PATCH(request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    const user = await updateUser(id, await readBody(request), await currentUserId());
    console.log(`User updated: ${user.username} by ${await currentActor()}`);
    return ok({ user });
  } catch (error) {
    return authError(error, 'Updating the user');
  }
}

export async function DELETE(_request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    await deleteUser(id, await currentUserId());
    console.log(`User deleted: ${id} by ${await currentActor()}`);
    return ok();
  } catch (error) {
    return authError(error, 'Deleting the user');
  }
}
