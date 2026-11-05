import { NextRequest } from 'next/server';
import { jsonError, jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { detectIndicator, lookupIndicator } from '@/lib/wazuh/threat-intel';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

// GET /api/threat-intelligence/lookup?value=185.220.101.1&start=…&end=…
export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  const indicator = detectIndicator(params.get('value') ?? '');
  if (!indicator) {
    return jsonError('Enter an IP address, a domain, or an MD5 / SHA1 / SHA256 hash.', 400, { message: 'Enter an IP address, a domain, or an MD5 / SHA1 / SHA256 hash.' });
  }

  try {
    const result = await lookupIndicator(indicator.kind, indicator.value, parseTimeWindow(params), isIndexerConfigured());
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), result });
  } catch (error) {
    const message = error instanceof Error && error.message.includes('Indexer') ? 'Wazuh Indexer unavailable' : 'Lookup failed';
    return jsonError(message, 502, { message });
  }
}
