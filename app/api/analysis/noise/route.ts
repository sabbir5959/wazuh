import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { getNoiseReport } from '@/lib/wazuh/rule-analytics';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  if (!isIndexerConfigured()) return jsonOk({ status: 'demo', message: 'Wazuh Indexer is not configured', updatedAt: new Date().toISOString(), report: null });
  try {
    const agent = request.nextUrl.searchParams.get('agent')?.trim() ?? '';
    const report = await getNoiseReport(parseTimeWindow(request.nextUrl.searchParams), /^\d{1,8}$/.test(agent) ? agent : null);
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), report });
  } catch (error) {
    console.error('Noise report error', error);
    return jsonOk({ status: 'error', message: 'Unable to analyse noise', updatedAt: new Date().toISOString(), report: null });
  }
}
