import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { getSourceGeography } from '@/lib/wazuh/network-analytics';
import { parseAlertFilters } from '@/lib/wazuh/param-parsers';
import { normalizeText } from '@/lib/wazuh/query-builder';

export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  const filters = { ...parseAlertFilters(request), port: normalizeText(params.get('port')), action: normalizeText(params.get('action')) };

  if (!isIndexerConfigured()) {
    return jsonOk({ status: 'demo', message: 'Demo / Not Connected', updatedAt: new Date().toISOString(), geography: null });
  }

  try {
    return jsonOk({ status: 'connected', message: 'Source geography loaded', updatedAt: new Date().toISOString(), geography: await getSourceGeography(filters) });
  } catch (error) {
    return jsonOk({
      status: 'error',
      message: error instanceof Error && error.message.includes('Indexer') ? 'Wazuh Indexer unavailable' : 'Unable to load source geography',
      updatedAt: new Date().toISOString(),
      geography: null
    });
  }
}
