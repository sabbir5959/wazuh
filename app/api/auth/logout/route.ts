import { NextResponse } from 'next/server';
import { currentActor } from '@/lib/auth/actor';
import { SESSION_COOKIE } from '@/lib/auth/session';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

export async function POST() {
  const actor = await currentActor();
  const response = NextResponse.json({ status: 'ok' }, { headers: { 'Cache-Control': 'no-store' } });
  response.cookies.delete(SESSION_COOKIE);
  await recordAudit({ category: 'auth', action: 'auth.logout', summary: `${actor} signed out`, target: `user:${actor}`, outcome: 'ok' });
  return response;
}
