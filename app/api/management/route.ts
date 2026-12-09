import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getManagementReport } from '@/lib/wazuh/management';

export const dynamic = 'force-dynamic';

/** Full Wazuh platform health: storage, log writing, Discover visibility and the reason for each. */
export async function GET(request: NextRequest) {
  try {
    const fresh = request.nextUrl.searchParams.get('fresh') === '1';
    return jsonOk(await getManagementReport({ fresh }));
  } catch (error) {
    console.error('Management health error', error);
    return jsonOk({ status: 'error', message: 'Could not read Wazuh health', updatedAt: new Date().toISOString() }, 500);
  }
}
