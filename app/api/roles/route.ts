import { NextRequest } from 'next/server';
import { currentActor } from '@/lib/auth/actor';
import { authError, ok, readBody } from '@/lib/auth/http';
import { createRole, listRoles } from '@/lib/auth/store';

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
    console.log(`Role created: ${role.name} by ${await currentActor()}`);
    return ok({ role });
  } catch (error) {
    return authError(error, 'Creating the role');
  }
}
