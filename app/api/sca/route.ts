import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getScaOverview } from '@/lib/wazuh/sca';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    return jsonOk(await getScaOverview());
  } catch (error) {
    console.error('SCA overview failed', error);
    return jsonOk({ status: 'error', message: 'The Wazuh Manager API could not be reached.' }, 502);
  }
}
