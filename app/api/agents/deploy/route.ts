import { getAgentDeployConfig } from '@/lib/wazuh/manager-client';
import { jsonOk } from '@/lib/wazuh/api-helpers';

export async function GET() {
  try {
    return jsonOk(await getAgentDeployConfig());
  } catch {
    return jsonOk({
      status: 'error',
      message: 'Wazuh Manager unavailable',
      managerVersion: null,
      serverAddress: '',
      groups: ['default']
    });
  }
}
