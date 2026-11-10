import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { parseVulnerabilityFilters } from '@/lib/wazuh/module-parsers';
import { getVulnerabilityModuleData } from '@/lib/wazuh/module-analytics';

export async function GET(request: NextRequest) {
  const filters = parseVulnerabilityFilters(request);

  try {
    const result = await getVulnerabilityModuleData({ filters, page: filters.page, pageSize: filters.pageSize });
    return jsonOk(result);
  } catch (error) {
    return jsonOk({
      status: 'error',
      message: error instanceof Error && error.message.includes('Indexer') ? 'Wazuh Indexer unavailable' : 'Unable to load vulnerability data',
      updatedAt: new Date().toISOString(),
      total: 0,
      page: filters.page,
      pageSize: filters.pageSize,
      items: [],
      summary: { total: 0, available: false, affectedAgents: 0, uniqueCves: 0, lastScan: null, severityDistribution: [], topCves: [], topOperatingSystems: [], topAgents: [], topPackages: [] }
    });
  }
}
