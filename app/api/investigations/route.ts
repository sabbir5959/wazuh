import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { parseDiscoverQuery, resolveSourceIndex } from '@/lib/wazuh/discover';
import { getInvestigation, getInvestigationLeads } from '@/lib/wazuh/investigation';
import { parseEntity } from '@/lib/wazuh/investigation-entities';

export async function GET(request: NextRequest) {
  const query = parseDiscoverQuery(request);
  if (!query) return jsonOk({ status: 'error', message: 'Invalid time range' }, 400);

  const params = request.nextUrl.searchParams;
  const requested = params.has('type') || params.has('value');
  const entity = parseEntity(params.get('type'), params.get('value'));
  if (requested && !entity) return jsonOk({ status: 'error', message: 'Invalid entity — check the type and value' }, 400);

  try {
    const scoped = { ...query, source: 'alerts' as const, index: resolveSourceIndex('alerts') };
    return jsonOk(entity ? await getInvestigation(scoped, entity) : await getInvestigationLeads(scoped));
  } catch (error) {
    const message = error instanceof Error ? error.message : '';
    const syntax = /query_shard_exception|parse_exception|Failed to parse query/i.test(message);
    return jsonOk({ status: 'error', message: syntax ? 'Search syntax error — check the query' : message.includes('Indexer') ? 'Wazuh Indexer unavailable' : 'Unable to load investigation data' });
  }
}
