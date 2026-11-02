import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { lookupIps } from '@/lib/wazuh/geoip';

// GET /api/geoip?ip=1.2.3.4&ip=5.6.7.8 (or ?ip=1.2.3.4,5.6.7.8)
export async function GET(request: NextRequest) {
  const ips = request.nextUrl.searchParams.getAll('ip').flatMap((value) => value.split(',')).slice(0, 200);
  const { available, items } = await lookupIps(ips);
  return jsonOk({
    status: available ? 'connected' : 'unavailable',
    message: available ? 'GeoIP lookup complete' : 'GeoIP database not found — check the geoipupdate container',
    items
  });
}
