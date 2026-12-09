import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { ManagementActionError, runManagementAction } from '@/lib/wazuh/management-actions';

export const dynamic = 'force-dynamic';

/**
 * The repair actions on the Wazuh Management page. POST, so the middleware requires `edit` on the
 * `management` module; a role with `view` can see the diagnosis but not act on it.
 */
export async function POST(request: NextRequest) {
  try {
    // Requiring a JSON content type makes browsers preflight cross-site writes, which this API never allows.
    if (!request.headers.get('content-type')?.includes('application/json')) throw new ManagementActionError('Content-Type must be application/json');
    const body = (await request.json().catch(() => {
      throw new ManagementActionError('Invalid JSON body');
    })) as Record<string, unknown>;
    const action = typeof body.action === 'string' ? body.action : '';
    const result = await runManagementAction(action, body);
    return jsonOk({ status: 'connected', ...result });
  } catch (error) {
    if (error instanceof ManagementActionError) return jsonOk({ status: 'error', message: error.message }, 400);
    console.error('Management action error', error);
    return jsonOk({ status: 'error', message: error instanceof Error ? error.message.slice(0, 220) : 'The action failed' }, 500);
  }
}
