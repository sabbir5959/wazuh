import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { getPlatformSettings } from '@/lib/wazuh/platform-settings';
import { getReport } from '@/lib/wazuh/report';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  const updatedAt = new Date().toISOString();
  const platform = await getPlatformSettings().catch(() => null);
  const org = { orgName: platform?.orgName ?? 'PayNext', timezone: platform?.timezone ?? 'Asia/Dhaka' };
  if (!isIndexerConfigured()) return jsonOk({ status: 'demo', message: 'Wazuh Indexer is not configured', updatedAt, org, report: null });
  try {
    const report = await getReport(parseTimeWindow(request.nextUrl.searchParams));
    return jsonOk({ status: 'connected', updatedAt, org, report });
  } catch (error) {
    console.error('Report error', error);
    return jsonOk({ status: 'error', message: 'Unable to build the report', updatedAt, org, report: null });
  }
}
