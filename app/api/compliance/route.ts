import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getComplianceReport } from '@/lib/wazuh/compliance';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  if (!isIndexerConfigured()) return jsonOk({ status: 'demo', message: 'Demo / Not Connected' });
  try {
    const framework = request.nextUrl.searchParams.get('framework') ?? 'pci_dss';
    const report = await getComplianceReport(framework, parseTimeWindow(request.nextUrl.searchParams));
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), report });
  } catch (error) {
    console.error('Compliance report failed', error);
    return jsonOk({ status: 'error', message: 'The Wazuh Indexer could not be reached.' }, 502);
  }
}
