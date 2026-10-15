import { NextRequest } from 'next/server';
import { getAgentsSummary } from '@/lib/wazuh/manager-client';
import { jsonOk } from '@/lib/wazuh/api-helpers';

export async function GET(_request: NextRequest) {
  try {
    const summary = await getAgentsSummary();
    return jsonOk(summary);
  } catch (error) {
    return jsonOk({
      status: 'error',
      message: error instanceof Error && error.message.includes('Manager') ? 'Wazuh Manager unavailable' : 'Unable to load agents',
      updatedAt: new Date().toISOString(),
      total: null,
      active: null
    });
  }
}
