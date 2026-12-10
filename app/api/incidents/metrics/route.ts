import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getSocMetrics } from '@/lib/wazuh/soc-metrics';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

export const dynamic = 'force-dynamic';

// How the SOC performed in a period. Reads only the dashboard's own incident and escalation records,
// so it answers even when the Indexer is down.
export async function GET(request: NextRequest) {
  try {
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), metrics: await getSocMetrics(parseTimeWindow(request.nextUrl.searchParams)) });
  } catch (error) {
    console.error('SOC metrics failed', error);
    return jsonOk({ status: 'error', message: 'Could not work out the SOC metrics' }, 500);
  }
}
