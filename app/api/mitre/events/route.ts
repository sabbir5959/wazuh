import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { parseMitreFilters } from '@/lib/wazuh/module-parsers';
import { getMitreModuleData } from '@/lib/wazuh/module-analytics';

export async function GET(request: NextRequest) {
  const filters = parseMitreFilters(request);

  try {
    const result = await getMitreModuleData({ filters, page: filters.page, pageSize: filters.pageSize });
    return jsonOk({
      status: result.status,
      message: result.message,
      updatedAt: result.updatedAt,
      total: result.total,
      page: result.page,
      pageSize: result.pageSize,
      items: result.items,
      pagination: { page: result.page, pageSize: result.pageSize, total: result.total, totalPages: Math.max(1, Math.ceil(result.total / result.pageSize)) }
    });
  } catch (error) {
    return jsonOk({
      status: 'error',
      message: error instanceof Error && error.message.includes('Indexer') ? 'Wazuh Indexer unavailable' : 'Unable to load MITRE events',
      updatedAt: new Date().toISOString(),
      total: 0,
      page: filters.page,
      pageSize: filters.pageSize,
      items: [],
      pagination: { page: filters.page, pageSize: filters.pageSize, total: 0, totalPages: 1 }
    });
  }
}
