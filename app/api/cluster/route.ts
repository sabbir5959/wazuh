import { NextRequest } from 'next/server';
import { getClusterNodes } from '@/lib/wazuh/manager-client';
import { jsonOk } from '@/lib/wazuh/api-helpers';

export async function GET(_request: NextRequest) {
  try {
    const items = await getClusterNodes();
    return jsonOk({
      status: items.length === 0 ? 'demo' : 'connected',
      message: items.length === 0 ? 'Demo / Not Connected' : 'Cluster loaded',
      updatedAt: new Date().toISOString(),
      items
    });
  } catch (error) {
    return jsonOk({
      status: 'error',
      message: error instanceof Error && error.message.includes('Manager') ? 'Wazuh Manager unavailable' : 'Unable to load cluster status',
      updatedAt: new Date().toISOString(),
      items: []
    });
  }
}
