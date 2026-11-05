import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { listIncidents } from '@/lib/wazuh/incident-store';
import { getIncidentSuggestions } from '@/lib/wazuh/incident-suggestions';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

export async function GET(request: NextRequest) {
  if (!isIndexerConfigured()) return jsonOk({ status: 'demo', message: 'Demo / Not Connected', total: 0, items: [] });
  try {
    const result = await getIncidentSuggestions(parseTimeWindow(request.nextUrl.searchParams), await listIncidents());
    return jsonOk({ status: 'connected', message: 'Suggestions loaded', ...result });
  } catch (error) {
    console.error('Incident suggestions failed', error);
    const message = 'Unable to load suggestions from the Wazuh Indexer';
    return jsonOk({ status: 'error', message, total: 0, items: [] });
  }
}
