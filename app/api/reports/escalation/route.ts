import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { getPlatformSettings } from '@/lib/wazuh/platform-settings';
import { previewEscalation } from '@/lib/wazuh/report-archive';
import { archiveError } from '../archive/helpers';

export const dynamic = 'force-dynamic';

// Preview of the critical activity in a period, plus a drafted note, before the analyst saves it.
export async function GET(request: NextRequest) {
  if (!isIndexerConfigured()) return jsonOk({ status: 'demo', message: 'Wazuh Indexer is not configured' });
  try {
    const params = request.nextUrl.searchParams;
    const settings = await getPlatformSettings().catch(() => ({ timezone: 'Asia/Dhaka' }));
    return jsonOk({ status: 'connected', timezone: settings.timezone, ...(await previewEscalation({ start: params.get('start'), end: params.get('end'), minLevel: params.get('minLevel') ?? 12 })) });
  } catch (error) {
    return archiveError(error, 'Loading critical activity');
  }
}
