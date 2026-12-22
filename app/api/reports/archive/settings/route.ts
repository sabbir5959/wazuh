import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { coversWholeDay, getPlatformSettings, saveDailyArchive, type DailyArchive } from '@/lib/wazuh/platform-settings';
import { archiveError, readJson } from '../helpers';

import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

const hour = (value: number) => `${String(value).padStart(2, '0')}:00`;
const window = (archive: DailyArchive) => (coversWholeDay(archive) ? 'the whole day' : `${hour(archive.dayStart)}–${hour(archive.dayEnd)}`);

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
      summary: `${actor} turned the automatic daily report ${dailyArchive.enabled ? `on, covering ${window(dailyArchive)} and keeping ${dailyArchive.retentionDays} days` : 'off'}`,
      target: 'daily-report',
      outcome: 'ok',
      detail: { enabled: dailyArchive.enabled, retentionDays: dailyArchive.retentionDays, covers: window(dailyArchive) }
    });
    return jsonOk({ status: 'connected', dailyArchive });
  } catch (error) {
    return archiveError(error, 'Saving archive settings');
  }
}
