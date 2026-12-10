import { NextRequest } from 'next/server';
import { currentActor, currentUserId } from '@/lib/auth/actor';
import { authError, ok, readBody } from '@/lib/auth/http';
import { deleteUser, listUsers, updateUser } from '@/lib/auth/store';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

type Context = { params: Promise<{ id: string }> };

/** The account as it stands, so the audit record can say what actually changed. */
async function snapshot(id: string) {
  return (await listUsers().catch(() => [])).find((user) => user.id === id) ?? null;
}

/** Name, email, role or disabled. Passwords are only changed through reset. */
export async function PATCH(request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    const before = await snapshot(id);
    const user = await updateUser(id, await readBody(request), await currentUserId());
    const actor = await currentActor();
    console.log(`User updated: ${user.username} by ${actor}`);

    // Only the fields that moved are recorded, so a role change is not buried in unchanged values.
    const changes: Record<string, string | boolean | null> = {};
    if (before && before.roleId !== user.roleId) { changes.roleFrom = before.roleId; changes.roleTo = user.roleId; }
    if (before && before.disabled !== user.disabled) changes.disabledTo = user.disabled;
    if (before && before.name !== user.name) { changes.nameFrom = before.name; changes.nameTo = user.name; }
    if (before && before.email !== user.email) { changes.emailFrom = before.email || null; changes.emailTo = user.email || null; }

    const what = changes.roleFrom
      ? `moved "${user.username}" from the ${changes.roleFrom} role to ${changes.roleTo}`
      : changes.disabledTo !== undefined
        ? `${user.disabled ? 'disabled' : 'enabled'} the account "${user.username}"`
        : `edited the account "${user.username}"`;

    await recordAudit({
      actor,
      category: 'users',
      action: 'user.update',
      summary: `${actor} ${what}`,
      target: `user:${user.username}`,
      outcome: 'ok',
      detail: Object.keys(changes).length ? changes : undefined
    });
    return ok({ user });
  } catch (error) {
    return authError(error, 'Updating the user');
  }
}

export async function DELETE(_request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    const before = await snapshot(id);
    await deleteUser(id, await currentUserId());
    const actor = await currentActor();
    console.log(`User deleted: ${id} by ${actor}`);
    await recordAudit({
      actor,
      category: 'users',
      action: 'user.delete',
      summary: `${actor} deleted the account "${before?.username ?? id}"`,
      target: `user:${before?.username ?? id}`,
      outcome: 'ok',
      detail: before ? { role: before.roleId, email: before.email || null } : undefined
    });
    return ok();
  } catch (error) {
    return authError(error, 'Deleting the user');
  }
}
