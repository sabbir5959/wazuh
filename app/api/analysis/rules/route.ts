import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { getRuleStats } from '@/lib/wazuh/rule-analytics';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  if (!isIndexerConfigured()) return jsonOk({ status: 'demo', message: 'Wazuh Indexer is not configured', updatedAt: new Date().toISOString(), stats: null });
  try {
    const stats = await getRuleStats(parseTimeWindow(request.nextUrl.searchParams));
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), stats });
  } catch (error) {
    console.error('Rule stats error', error);
    return jsonOk({ status: 'error', message: 'Unable to load rule statistics', updatedAt: new Date().toISOString(), stats: null });
  }
}
