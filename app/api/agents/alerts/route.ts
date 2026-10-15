import { NextRequest } from 'next/server';
import { getAgentAlertCounts } from '@/lib/wazuh/indexer-client';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { parseAlertFilters } from '@/lib/wazuh/param-parsers';

export async function GET(request: NextRequest) {
  const filters = parseAlertFilters(request);

  try {
    const items = await getAgentAlertCounts(filters);
    return jsonOk({
      status: 'connected',
      message: 'Agent alert counts loaded',
      updatedAt: new Date().toISOString(),
      items
    });
  } catch (error) {
    return jsonOk({
      status: 'error',
      message: error instanceof Error && error.message.includes('Indexer') ? 'Wazuh Indexer unavailable' : 'Unable to load agent alert counts',
      updatedAt: new Date().toISOString(),
      items: []
    });
  }
}
