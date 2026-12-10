import { jsonOk } from '@/lib/wazuh/api-helpers';
import { listAssignees } from '@/lib/wazuh/assignees';

export const dynamic = 'force-dynamic';

/** Who an incident can be handed to, with each person's current load. */
export async function GET() {
  try {
    return jsonOk({ status: 'connected', assignees: await listAssignees() });
  } catch (error) {
    console.error('Assignee list failed', error);
    return jsonOk({ status: 'error', message: 'The list of people could not be read.', assignees: [] }, 500);
  }
}
