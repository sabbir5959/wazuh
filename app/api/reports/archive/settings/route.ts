import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getPlatformSettings, saveDailyArchive } from '@/lib/wazuh/platform-settings';
import { archiveError, readJson } from '../helpers';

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
    return jsonOk({ status: 'connected', dailyArchive: await saveDailyArchive(await readJson(request)) });
  } catch (error) {
    return archiveError(error, 'Saving archive settings');
  }
}
