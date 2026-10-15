import { NextRequest } from 'next/server';
import { getActiveAgentCount } from '@/lib/wazuh/manager-client';
import { getAlertAnalytics } from '@/lib/wazuh/indexer-client';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { parseAlertFilters } from '@/lib/wazuh/param-parsers';

export async function GET(request: NextRequest) {
  const filters = parseAlertFilters(request);
  const [analyticsResult, activeAgentsResult] = await Promise.allSettled([getAlertAnalytics(filters), getActiveAgentCount()]);

  const analytics = analyticsResult.status === 'fulfilled' ? analyticsResult.value : null;
  const activeAgents = activeAgentsResult.status === 'fulfilled' ? activeAgentsResult.value : null;

  const status = analyticsResult.status === 'rejected' || activeAgentsResult.status === 'rejected' ? 'error' : 'connected';
  const message =
    analyticsResult.status === 'rejected'
      ? analyticsResult.reason instanceof Error
        ? analyticsResult.reason.message.includes('Indexer')
          ? 'Wazuh Indexer unavailable'
          : analyticsResult.reason.message
        : 'Wazuh Indexer unavailable'
      : activeAgentsResult.status === 'rejected'
        ? 'Wazuh Manager unavailable'
        : 'Wazuh stats loaded';

  return jsonOk({
    status,
    message,
    updatedAt: new Date().toISOString(),
    kpis: {
      totalAlerts: analytics?.totalAlerts ?? null,
      critical: analytics?.critical ?? null,
      high: analytics?.high ?? null,
      medium: analytics?.medium ?? null,
      low: analytics?.low ?? null,
      activeAgents: activeAgents ?? null
    },
    alertTrend: analytics?.alertTrend ?? [],
    severityDistribution: analytics?.severityDistribution ?? [],
    productOptions: analytics?.productOptions ?? [],
    eventCategoryOptions: analytics?.eventCategoryOptions ?? [],
    topDestinationIps: analytics?.topDestinationIps ?? [],
    topAgents: analytics?.topAgents ?? [],
    topUsers: analytics?.topUsers ?? []
  });
}
