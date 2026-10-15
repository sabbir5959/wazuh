import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { getNetworkData } from '@/lib/wazuh/network-analytics';
import { parseAlertFilters, parsePage } from '@/lib/wazuh/param-parsers';
import { normalizeText } from '@/lib/wazuh/query-builder';

export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  const filters = { ...parseAlertFilters(request), port: normalizeText(params.get('port')), action: normalizeText(params.get('action')) };
  const { pageSize } = parsePage(request);

  if (!isIndexerConfigured()) {
    return jsonOk({ status: 'demo', message: 'Demo / Not Connected', updatedAt: new Date().toISOString(), summary: null, items: [] });
  }

  try {
    const result = await getNetworkData(filters, pageSize);
    return jsonOk({ status: 'connected', message: 'Network data loaded', updatedAt: new Date().toISOString(), ...result });
  } catch (error) {
    return jsonOk({
      status: 'error',
      message: error instanceof Error && error.message.includes('Indexer') ? `Wazuh Indexer unavailable: ${error.message.slice(0, 160)}` : 'Unable to load network data',
      updatedAt: new Date().toISOString(),
      summary: null,
      items: []
    });
  }
}
