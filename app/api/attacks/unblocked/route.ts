import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getUnblockedEvents } from '@/lib/wazuh/attack-analytics';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

export const dynamic = 'force-dynamic';

// One page of the attacks the appliance logged and did not stop. Separate from /api/attacks
// because the breakdown is a whole-window aggregation that must not be recomputed every time
// someone turns a page, and this is a flat search that must not be capped at what a top_hits
// aggregation can carry.

export async function GET(request: NextRequest) {
  if (!isIndexerConfigured()) {
    return jsonOk({ status: 'demo', message: 'Wazuh Indexer is not configured', updatedAt: new Date().toISOString(), page: null });
  }
  const params = request.nextUrl.searchParams;
  const number = Number(params.get('page') ?? '1');
  const size = Number(params.get('pageSize') ?? '25');
  const agent = params.get('agent')?.trim() ?? '';

  try {
    const page = await getUnblockedEvents(parseTimeWindow(params), /^\d{1,8}$/.test(agent) ? agent : null, {
      page: Number.isFinite(number) ? number : 1,
      pageSize: Number.isFinite(size) ? size : 25,
      kind: params.get('kind'),
      sort: params.get('sort') === 'severity' ? 'severity' : 'recent'
    });
    return jsonOk({ status: 'connected', updatedAt: page.updatedAt, page });
  } catch (error) {
    console.error('Unblocked attacks error', error);
    return jsonOk({ status: 'error', message: 'Unable to list the attacks that were not blocked', updatedAt: new Date().toISOString(), page: null });
  }
}
