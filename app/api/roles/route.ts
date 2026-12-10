import { NextRequest } from 'next/server';
import { currentActor } from '@/lib/auth/actor';
import { authError, ok, readBody } from '@/lib/auth/http';
import { MODULE_KEYS } from '@/lib/auth/modules';
import { createRole, listRoles } from '@/lib/auth/store';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    return ok({ roles: await listRoles() });
  } catch (error) {
    return authError(error, 'Loading roles');
  }
}

export async function POST(request: NextRequest) {
  try {
    const role = await createRole(await readBody(request));
    const actor = await currentActor();
    console.log(`Role created: ${role.name} by ${actor}`);
    const granted = MODULE_KEYS.filter((key) => role.permissions[key] !== 'none');
    await recordAudit({
      actor,
      category: 'users',
      action: 'role.create',
      summary: `${actor} created the role "${role.name}" with access to ${granted.length} module${granted.length === 1 ? '' : 's'}`,
      target: `role:${role.name}`,
      outcome: 'ok',
      detail: { modules: granted.map((key) => `${key}=${role.permissions[key]}`).join(', ') || 'none' }
    });
    return ok({ role });
  } catch (error) {
    return authError(error, 'Creating the role');
  }
}
