import { NextRequest } from 'next/server';
import { getAgentDevice } from '@/lib/wazuh/manager-client';
import { jsonError, jsonOk } from '@/lib/wazuh/api-helpers';

export async function GET(request: NextRequest) {
  const agentId = request.nextUrl.searchParams.get('agent')?.trim() ?? '';
  if (!/^\d{3,5}$/.test(agentId)) {
    return jsonError('Invalid agent id', 400);
  }

  try {
    return jsonOk(await getAgentDevice(agentId));
  } catch {
    return jsonOk({
      status: 'error',
      message: 'Wazuh Manager unavailable',
      agentId,
      hostname: null,
      architecture: null,
      osName: null,
      kernel: null,
      cpu: null,
      cpuCores: null,
      ramTotalKb: null,
      boardSerial: null,
      agentPackage: null,
      interfaces: [],
      scanTime: null
    });
  }
}
