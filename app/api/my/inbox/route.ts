import { NextRequest } from 'next/server';
import { currentActor } from '@/lib/auth/actor';
import { jsonError, jsonOk } from '@/lib/wazuh/api-helpers';
import { getInbox, markRead } from '@/lib/wazuh/user-inbox';

export const dynamic = 'force-dynamic';

// A user's own notifications and their own queue of work. Every signed-in account may read this,
// because it only ever returns the caller's own rows — the username comes from the session, never
// from the request, so one analyst cannot read another's inbox.

export async function GET() {
  const me = await currentActor();
  if (me === 'system') return jsonError('Sign in required', 401);
  try {
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), inbox: await getInbox(me) });
  } catch (error) {
    console.error('Inbox read failed', error);
    return jsonOk({ status: 'error', message: 'Your notifications could not be read.' }, 500);
  }
}

/** { ids: [...] } marks those read; an empty or missing list marks everything read. */
export async function POST(request: NextRequest) {
  const me = await currentActor();
  if (me === 'system') return jsonError('Sign in required', 401);
  try {
    const body = (await request.json().catch(() => ({}))) as { ids?: unknown };
    const ids = Array.isArray(body.ids) ? body.ids.filter((id): id is string => typeof id === 'string').slice(0, 500) : undefined;
    return jsonOk({ status: 'connected', marked: await markRead(me, ids) });
  } catch (error) {
    console.error('Marking notifications read failed', error);
    return jsonOk({ status: 'error', message: 'Could not mark those read.' }, 500);
  }
}
