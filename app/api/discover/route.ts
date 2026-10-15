import { NextRequest, NextResponse } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { parsePage } from '@/lib/wazuh/param-parsers';
import { exportDiscoverCsv, isValidField, parseDiscoverQuery, searchDiscover } from '@/lib/wazuh/discover';

export async function GET(request: NextRequest) {
  const query = parseDiscoverQuery(request);
  const params = request.nextUrl.searchParams;
  const { page } = parsePage(request);
  const pageSize = Math.min(Math.max(Number(params.get('pageSize')) || 50, 1), 500);
  const empty = { updatedAt: new Date().toISOString(), took: null, total: 0, interval: null, histogram: [], hits: [] };

  if (!query) return jsonOk({ status: 'error', message: 'Invalid time range', ...empty }, 400);

  try {
    if (params.get('format') === 'csv') {
      const columns = (params.get('cols') ?? '').split(',').filter(isValidField).slice(0, 50);
      const csv = await exportDiscoverCsv(query, columns, params.get('order') === 'asc' ? 'asc' : 'desc');
      return new NextResponse(csv, {
        headers: {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': `attachment; filename="wazuh-events-${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.csv"`
        }
      });
    }

    return jsonOk(await searchDiscover(query, {
      interval: params.get('interval') ?? 'auto',
      order: params.get('order') === 'asc' ? 'asc' : 'desc',
      page,
      pageSize
    }));
  } catch (error) {
    const message = error instanceof Error ? error.message : '';
    // Surface query syntax errors so the analyst can fix the search.
    const syntax = /query_shard_exception|parse_exception|Failed to parse query/i.test(message);
    return jsonOk({ status: 'error', message: syntax ? 'Search syntax error — check the query' : message.includes('Indexer') ? 'Wazuh Indexer unavailable' : 'Unable to load documents', ...empty });
  }
}
