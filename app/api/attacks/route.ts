import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getAttackBreakdown } from '@/lib/wazuh/attack-analytics';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  if (!isIndexerConfigured()) {
    return jsonOk({ status: 'demo', message: 'Wazuh Indexer is not configured', updatedAt: new Date().toISOString(), breakdown: null });
  }
  try {
    const agent = request.nextUrl.searchParams.get('agent')?.trim() ?? '';
    const breakdown = await getAttackBreakdown(
      parseTimeWindow(request.nextUrl.searchParams),
      /^\d{1,8}$/.test(agent) ? agent : null
    );
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), breakdown });
  } catch (error) {
    console.error('Attack breakdown error', error);
    return jsonOk({ status: 'error', message: 'Unable to break alerts down by attack type', updatedAt: new Date().toISOString(), breakdown: null });
  }
}
