import { NextRequest } from 'next/server';
import { getTopSourceIps } from '@/lib/wazuh/indexer-client';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { parseAlertFilters } from '@/lib/wazuh/param-parsers';

export async function GET(request: NextRequest) {
  const filters = parseAlertFilters(request);

  try {
    const items = await getTopSourceIps(filters);
    return jsonOk({
      status: 'connected',
      message: 'Top source IPs loaded',
      updatedAt: new Date().toISOString(),
      items
    });
  } catch (error) {
    return jsonOk({
      status: 'error',
      message: error instanceof Error && error.message.includes('Indexer') ? 'Wazuh Indexer unavailable' : 'Unable to load source IP data',
      updatedAt: new Date().toISOString(),
      items: []
    });
  }
}
