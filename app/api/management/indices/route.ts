import { jsonOk } from '@/lib/wazuh/api-helpers';
import { ManagementActionError, listAlertIndices } from '@/lib/wazuh/management-actions';

export const dynamic = 'force-dynamic';

/** The full alert-index list for the "free space" dialog; the report itself only carries the largest. */
export async function GET() {
  try {
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), ...(await listAlertIndices()) });
  } catch (error) {
    if (error instanceof ManagementActionError) return jsonOk({ status: 'error', message: error.message }, 400);
    console.error('Alert index list error', error);
    return jsonOk({ status: 'error', message: 'Could not list the alert indices' }, 500);
  }
}
