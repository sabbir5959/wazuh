import { NextRequest } from 'next/server';
import { jsonError, jsonOk } from '@/lib/wazuh/api-helpers';
import { isManagerConfigured } from '@/lib/wazuh/manager-client';
import { getScaChecks } from '@/lib/wazuh/sca';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  const agent = request.nextUrl.searchParams.get('agent')?.trim();
  const policy = request.nextUrl.searchParams.get('policy')?.trim();
  if (!agent || !policy) return jsonError('Both "agent" and "policy" are required', 400);
  if (!isManagerConfigured()) return jsonOk({ status: 'demo', message: 'Demo / Not Connected' });

  try {
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), result: await getScaChecks(agent, policy) });
  } catch (error) {
    console.error('SCA checks failed', error);
    return jsonOk({ status: 'error', message: 'Wazuh returned no scan results for that policy on that machine.' }, 502);
  }
}
