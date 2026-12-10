import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getPlatformSettings, saveDailyArchive } from '@/lib/wazuh/platform-settings';
import { archiveError, readJson } from '../helpers';

import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const settings = await getPlatformSettings();
    return jsonOk({ status: 'connected', dailyArchive: settings.dailyArchive, timezone: settings.timezone });
  } catch (error) {
    return archiveError(error, 'Loading archive settings');
  }
}

export async function PUT(request: NextRequest) {
  try {
    const dailyArchive = await saveDailyArchive(await readJson(request));
    const actor = await currentActor();
    await recordAudit({
      actor,
      category: 'reports',
      action: 'report.dailyArchive',
      summary: `${actor} turned the automatic daily report ${dailyArchive.enabled ? `on, keeping ${dailyArchive.retentionDays} days` : 'off'}`,
      target: 'daily-report',
      outcome: 'ok',
      detail: { enabled: dailyArchive.enabled, retentionDays: dailyArchive.retentionDays }
    });
    return jsonOk({ status: 'connected', dailyArchive });
  } catch (error) {
    return archiveError(error, 'Saving archive settings');
  }
}
