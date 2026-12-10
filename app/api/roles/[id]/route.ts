import { NextRequest } from 'next/server';
import { currentActor } from '@/lib/auth/actor';
import { authError, ok, readBody } from '@/lib/auth/http';
import { MODULE_KEYS } from '@/lib/auth/modules';
import { deleteRole, listRoles, updateRole } from '@/lib/auth/store';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

type Context = { params: Promise<{ id: string }> };

async function snapshot(id: string) {
  return (await listRoles().catch(() => [])).find((role) => role.id === id) ?? null;
}

export async function PUT(request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    const before = await snapshot(id);
    const role = await updateRole(id, await readBody(request));
    const actor = await currentActor();
    console.log(`Role updated: ${role.name} by ${actor}`);

    // A permission change is the one thing worth reading later, so it is spelled out per module.
    const moved = before
      ? MODULE_KEYS.filter((key) => before.permissions[key] !== role.permissions[key]).map((key) => `${key}: ${before.permissions[key]} → ${role.permissions[key]}`)
      : [];
    const renamed = before && before.name !== role.name ? `renamed "${before.name}" to "${role.name}"` : '';
    const what = moved.length
      ? `changed what the role "${role.name}" can reach (${moved.length} module${moved.length === 1 ? '' : 's'})`
      : renamed || `saved the role "${role.name}" with no change to its access`;

    await recordAudit({
      actor,
      category: 'users',
      action: 'role.update',
      summary: `${actor} ${what}`,
      target: `role:${role.name}`,
      outcome: 'ok',
      detail: moved.length ? { changed: moved.join('; ') } : undefined
    });
    return ok({ role });
  } catch (error) {
    return authError(error, 'Saving the role');
  }
}

export async function DELETE(_request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    const before = await snapshot(id);
    await deleteRole(id);
    const actor = await currentActor();
    console.log(`Role deleted: ${id} by ${actor}`);
    await recordAudit({
      actor,
      category: 'users',
      action: 'role.delete',
      summary: `${actor} deleted the role "${before?.name ?? id}"`,
      target: `role:${before?.name ?? id}`,
      outcome: 'ok'
    });
    return ok();
  } catch (error) {
    return authError(error, 'Deleting the role');
  }
}
