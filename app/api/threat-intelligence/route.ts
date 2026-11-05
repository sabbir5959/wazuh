import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { feedStatuses } from '@/lib/wazuh/intel-feeds';
import { getThreatIntelOverview } from '@/lib/wazuh/threat-intel';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

export async function GET(request: NextRequest) {
  const window = parseTimeWindow(request.nextUrl.searchParams);

  if (!isIndexerConfigured()) {
    return jsonOk({ status: 'demo', message: 'Demo / Not Connected', updatedAt: new Date().toISOString(), overview: null, feeds: feedStatuses() });
  }

  try {
    const overview = await getThreatIntelOverview(window);
    return jsonOk({ status: 'connected', message: 'Threat intelligence loaded', updatedAt: new Date().toISOString(), overview, feeds: overview.feeds });
  } catch (error) {
    return jsonOk({
      status: 'error',
      message: error instanceof Error && error.message.includes('Indexer') ? `Wazuh Indexer unavailable: ${error.message.slice(0, 160)}` : 'Unable to load threat intelligence',
      updatedAt: new Date().toISOString(),
      overview: null,
      feeds: feedStatuses()
    });
  }
}
