import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { parseFimFilters } from '@/lib/wazuh/module-parsers';
import { getFimModuleData } from '@/lib/wazuh/module-analytics';

export async function GET(request: NextRequest) {
  const filters = parseFimFilters(request);

  try {
    const result = await getFimModuleData({ filters, page: filters.page, pageSize: filters.pageSize });
    return jsonOk(result);
  } catch (error) {
    return jsonOk({
      status: 'error',
      message: error instanceof Error && error.message.includes('Indexer') ? 'Wazuh Indexer unavailable' : 'Unable to load FIM data',
      updatedAt: new Date().toISOString(),
      total: 0,
      page: filters.page,
      pageSize: filters.pageSize,
      items: [],
      summary: { total: 0, timeline: [], actions: [], topAgents: [], agentCount: 0, otherAgents: 0, topRules: [], otherRules: 0, topUsers: [], topPaths: [], modified: 0, added: 0, deleted: 0 }
    });
  }
}
