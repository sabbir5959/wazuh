import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getManagementPulse } from '@/lib/wazuh/management';

export const dynamic = 'force-dynamic';

/**
 * The header badge. Any signed-in user may read it — it carries a level and the names of the
 * failing areas, never disk figures, log lines or host names. The detail stays on /management,
 * which the `management` module guards.
 */
export async function GET() {
  try {
    return jsonOk(await getManagementPulse());
  } catch {
    return jsonOk({ level: 'off', headline: 'Health unknown', issues: 0, areas: [], updatedAt: new Date().toISOString() });
  }
}
