import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { sendTestEmail } from '@/lib/wazuh/report-email';
import { archiveError, readJson } from '../../archive/helpers';

import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  try {
    const { result, preview } = await sendTestEmail(await readJson(request));
    const actor = await currentActor();
    await recordAudit({
      actor,
      category: 'reports',
      action: 'report.emailTest',
      summary: result.ok ? `${actor} sent a test email` : `${actor} tried to send a test email and it failed`,
      target: 'report-email',
      outcome: result.ok ? 'ok' : 'error',
      ...(result.ok ? {} : { detail: { error: result.error ?? 'unknown' } })
    });
    return result.ok ? jsonOk({ status: 'connected', ok: true, sentAs: preview }) : jsonOk({ status: 'error', message: result.error }, 502);
  } catch (error) {
    return archiveError(error, 'Sending the test email');
  }
}
