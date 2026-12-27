import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { getBrief, WINDOWS } from '@/lib/advisories/brief';

// The feeds are fetched on the server and cached on disk, so this route is cheap to poll and the
// browser never talks to cisa.gov or nist.gov itself — one less thing leaving the network, and it
// works from a workstation that has no outbound access of its own.
export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const brief = await getBrief({ estateAvailable: isIndexerConfigured() });
    return jsonOk({ status: 'ok', windows: WINDOWS, brief });
  } catch (error) {
    return jsonOk({
      status: 'error',
      message: error instanceof Error ? error.message.slice(0, 200) : 'Unable to build the advisory brief',
      windows: WINDOWS,
      brief: null
    });
  }
}
