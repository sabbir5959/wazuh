import { NextRequest } from 'next/server';
import { getAgentInventory } from '@/lib/wazuh/agent-inventory';
import { AGENT_INVENTORY_KINDS, type AgentInventoryKind } from '@/lib/wazuh/types';
import { jsonError, jsonOk } from '@/lib/wazuh/api-helpers';

const isKind = (value: string): value is AgentInventoryKind => (AGENT_INVENTORY_KINDS as readonly string[]).includes(value);

export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  const agentId = params.get('agent')?.trim() ?? '';
  const kind = params.get('kind')?.trim() ?? '';

  if (!/^\d{3,5}$/.test(agentId)) return jsonError('Invalid agent id', 400);
  if (!isKind(kind)) return jsonError('Unknown inventory section', 400);

  const offset = Number(params.get('offset') ?? 0);
  const limit = Number(params.get('limit') ?? 0);

  return jsonOk(
    await getAgentInventory({
      agentId,
      kind,
      search: params.get('search') ?? '',
      offset: Number.isFinite(offset) ? offset : 0,
      limit: Number.isFinite(limit) && limit > 0 ? limit : undefined
    })
  );
}
