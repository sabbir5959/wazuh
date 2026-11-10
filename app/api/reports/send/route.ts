import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { sendReportNow } from '@/lib/wazuh/report-delivery';
import { isIsoDate } from '@/lib/wazuh/time-window';

export const dynamic = 'force-dynamic';

// Posts the summary of the period currently shown on the Reports page to Discord.
export async function POST(request: NextRequest) {
  if (!request.headers.get('content-type')?.includes('application/json')) return jsonOk({ status: 'error', message: 'Content-Type must be application/json' }, 400);
  const body = (await request.json().catch(() => ({}))) as { start?: string; end?: string };
  if (!isIsoDate(body.start) || !isIsoDate(body.end) || Date.parse(body.start) >= Date.parse(body.end)) return jsonOk({ status: 'error', message: 'A valid start and end are required' }, 400);
  try {
    const result = await sendReportNow(body.start, body.end);
    return result.ok ? jsonOk({ status: 'connected', ok: true }) : jsonOk({ status: 'error', message: result.error }, 502);
  } catch (error) {
    console.error('Report send error', error);
    return jsonOk({ status: 'error', message: 'Could not send the summary' }, 500);
  }
}
