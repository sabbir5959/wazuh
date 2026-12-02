import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { parseDiscoverQuery, resolveSourceIndex } from '@/lib/wazuh/discover';
import { getThreatHuntingDashboard } from '@/lib/wazuh/threat-hunting';

export async function GET(request: NextRequest) {
  const query = parseDiscoverQuery(request);
  if (!query) return jsonOk({ status: 'error', message: 'Invalid time range' }, 400);

  try {
    return jsonOk(await getThreatHuntingDashboard({ ...query, source: 'alerts', index: resolveSourceIndex('alerts') }));
  } catch (error) {
    const message = error instanceof Error ? error.message : '';
    const syntax = /query_shard_exception|parse_exception|Failed to parse query/i.test(message);
    return jsonOk({ status: 'error', message: syntax ? 'Search syntax error — check the query' : message.includes('Indexer') ? 'Wazuh Indexer unavailable' : 'Unable to load threat hunting data' });
  }
}
