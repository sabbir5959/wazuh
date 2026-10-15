import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { DISCOVER_INDICES, getDiscoverFields, type DiscoverIndex } from '@/lib/wazuh/discover';

export async function GET(request: NextRequest) {
  const raw = request.nextUrl.searchParams.get('index') ?? '';
  const index: DiscoverIndex = (DISCOVER_INDICES as readonly string[]).includes(raw) ? (raw as DiscoverIndex) : 'wazuh-alerts-*';
  try {
    return jsonOk({ status: 'connected', fields: await getDiscoverFields(index) });
  } catch {
    return jsonOk({ status: 'error', message: 'Unable to load fields', fields: [] });
  }
}
