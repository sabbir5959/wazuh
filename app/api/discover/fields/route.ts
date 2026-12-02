import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getDiscoverFields, parseSource, resolveSourceIndex } from '@/lib/wazuh/discover';

export async function GET(request: NextRequest) {
  const index = resolveSourceIndex(parseSource(request.nextUrl.searchParams.get('index')));
  try {
    return jsonOk({ status: 'connected', fields: await getDiscoverFields(index) });
  } catch {
    return jsonOk({ status: 'error', message: 'Unable to load fields', fields: [] });
  }
}
