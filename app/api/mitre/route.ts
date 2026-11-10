import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { parseMitreFilters } from '@/lib/wazuh/module-parsers';
import { getMitreModuleData } from '@/lib/wazuh/module-analytics';

export async function GET(request: NextRequest) {
  const filters = parseMitreFilters(request);

  try {
    const result = await getMitreModuleData({ filters, page: filters.page, pageSize: filters.pageSize });
    return jsonOk(result);
  } catch (error) {
    return jsonOk({
      status: 'error',
      message: error instanceof Error && error.message.includes('Indexer') ? 'Wazuh Indexer unavailable' : 'Unable to load MITRE data',
      updatedAt: new Date().toISOString(),
      total: 0,
      page: filters.page,
      pageSize: filters.pageSize,
      items: [],
      summary: { total: 0, timeline: [], topTactics: [], topTechniques: [], topRules: [], topAgents: [], severity: {}, techniqueCount: 0, tacticCount: 0, affectedAgents: 0, ruleCount: 0 }
    });
  }
}
