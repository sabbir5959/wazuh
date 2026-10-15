import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getFieldValues, isValidField, parseDiscoverQuery } from '@/lib/wazuh/discover';

export async function GET(request: NextRequest) {
  const query = parseDiscoverQuery(request);
  const field = request.nextUrl.searchParams.get('field') ?? '';
  if (!query || !isValidField(field)) return jsonOk({ status: 'error', message: 'Invalid request' }, 400);

  try {
    return jsonOk({ status: 'connected', ...(await getFieldValues(query, field)) });
  } catch {
    return jsonOk({ status: 'error', message: 'Unable to load field values', aggregatable: false, total: 0, present: 0, values: [] });
  }
}
