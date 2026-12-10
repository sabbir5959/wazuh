import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { sendReportNow } from '@/lib/wazuh/report-delivery';
import { isIsoDate } from '@/lib/wazuh/time-window';

import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

// Posts the summary of the period currently shown on the Reports page to Discord.
export async function POST(request: NextRequest) {
  if (!request.headers.get('content-type')?.includes('application/json')) return jsonOk({ status: 'error', message: 'Content-Type must be application/json' }, 400);
  const body = (await request.json().catch(() => ({}))) as { start?: string; end?: string };
  if (!isIsoDate(body.start) || !isIsoDate(body.end) || Date.parse(body.start) >= Date.parse(body.end)) return jsonOk({ status: 'error', message: 'A valid start and end are required' }, 400);
  try {
    const result = await sendReportNow(body.start, body.end);
    const actor = await currentActor();
    await recordAudit({
      actor,
      category: 'reports',
      action: 'report.send',
      summary: result.ok
        ? `${actor} sent a SOC summary to Discord for ${body.start.slice(0, 10)} → ${body.end.slice(0, 10)}`
        : `${actor} tried to send a SOC summary to Discord and it failed`,
      target: null,
      outcome: result.ok ? 'ok' : 'error',
      detail: result.ok ? { window: `${body.start} → ${body.end}` } : { error: result.error ?? 'unknown' }
    });
    return result.ok ? jsonOk({ status: 'connected', ok: true }) : jsonOk({ status: 'error', message: result.error }, 502);
  } catch (error) {
    console.error('Report send error', error);
    return jsonOk({ status: 'error', message: 'Could not send the summary' }, 500);
  }
}
