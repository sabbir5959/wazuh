import { NextRequest } from 'next/server';
import { searchAlerts } from '@/lib/wazuh/indexer-client';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { parseAlertFilters, parsePage } from '@/lib/wazuh/param-parsers';

export async function GET(request: NextRequest) {
  const filters = parseAlertFilters(request);
  const { page, pageSize } = parsePage(request);

  try {
    const result = await searchAlerts(filters, page, pageSize);
    return jsonOk({
      status: 'connected',
      message: 'Recent alerts loaded',
      updatedAt: new Date().toISOString(),
      total: result.total,
      items: result.items,
      pagination: {
        page,
        pageSize,
        total: result.total,
        totalPages: Math.max(1, Math.ceil(result.total / pageSize))
      }
    });
  } catch (error) {
    return jsonOk({
      status: 'error',
      message: error instanceof Error && error.message.includes('Indexer') ? 'Wazuh Indexer unavailable' : 'Unable to load alerts',
      updatedAt: new Date().toISOString(),
      total: 0,
      items: [],
      pagination: {
        page,
        pageSize,
        total: 0,
        totalPages: 1
      }
    });
  }
}
