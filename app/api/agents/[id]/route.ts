import { NextRequest } from 'next/server';
import { jsonError, jsonOk } from '@/lib/wazuh/api-helpers';
import { AgentInputError, removeAgent } from '@/lib/wazuh/manager-client';
import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

// Removing an agent is the one write this page makes, so it is a route of its own: the middleware
// lets a DELETE through only for a role with "edit" on Agents, and every attempt is audited.
export async function DELETE(_request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const actor = await currentActor();
  try {
    const result = await removeAgent(id);
    await recordAudit({
      actor,
      category: 'management',
      action: 'agent.remove',
      summary: `${actor} removed agent ${id} from the Wazuh manager`,
      target: id,
      outcome: 'ok',
      detail: { message: result.message }
    });
    return jsonOk({ status: 'ok', id, message: result.message });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Could not remove the agent';
    await recordAudit({
      actor,
      category: 'management',
      action: 'agent.remove',
      summary: `${actor} tried to remove agent ${id}, and it was refused`,
      target: id,
      outcome: 'error',
      detail: { error: message }
    });
    return jsonError(message, error instanceof AgentInputError ? 400 : 502);
  }
}
