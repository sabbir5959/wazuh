import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { smtpStatus } from '@/lib/wazuh/mailer';
import { readPlatformStore, saveEmailSettings } from '@/lib/wazuh/platform-settings';
import { senderPreview } from '@/lib/wazuh/report-email';
import { archiveError, readJson } from '../../archive/helpers';

import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

const smtp = () => {
  const status = smtpStatus();
  return { configured: status.configured, host: status.host, from: status.from };
};

export async function GET() {
  try {
    const { settings, state } = await readPlatformStore();
    // `lastDailyEmail` lets the card say whether the automatic email actually went out.
    return jsonOk({ status: 'connected', email: settings.email, smtp: smtp(), sentAs: await senderPreview(), lastDailyEmail: state.lastDailyEmail ?? null, timezone: settings.timezone });
  } catch (error) {
    return archiveError(error, 'Loading email settings');
  }
}

export async function PUT(request: NextRequest) {
  try {
    const email = await saveEmailSettings(await readJson(request));
    const actor = await currentActor();
    await recordAudit({
      actor,
      category: 'reports',
      action: 'report.emailSettings',
      summary: `${actor} saved the report email settings — the daily report is ${email.dailyEnabled ? 'emailed' : 'not emailed'} to ${email.to.length} recipient${email.to.length === 1 ? '' : 's'}`,
      target: 'report-email',
      outcome: 'ok',
      detail: { dailyEnabled: email.dailyEnabled, recipients: email.to.length, cc: email.cc.length }
    });
    return jsonOk({ status: 'connected', email, smtp: smtp(), sentAs: await senderPreview() });
  } catch (error) {
    return archiveError(error, 'Saving email settings');
  }
}
