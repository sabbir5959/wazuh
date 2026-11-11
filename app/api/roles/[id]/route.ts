import { NextRequest } from 'next/server';
import { currentActor } from '@/lib/auth/actor';
import { authError, ok, readBody } from '@/lib/auth/http';
import { deleteRole, updateRole } from '@/lib/auth/store';

export const dynamic = 'force-dynamic';

type Context = { params: Promise<{ id: string }> };

export async function PUT(request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    const role = await updateRole(id, await readBody(request));
    console.log(`Role updated: ${role.name} by ${await currentActor()}`);
    return ok({ role });
  } catch (error) {
    return authError(error, 'Saving the role');
  }
}

export async function DELETE(_request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    await deleteRole(id);
    console.log(`Role deleted: ${id} by ${await currentActor()}`);
    return ok();
  } catch (error) {
    return authError(error, 'Deleting the role');
  }
}
