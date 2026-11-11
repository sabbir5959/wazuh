import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { readStore as readNotificationStore } from '@/lib/wazuh/notification-settings';
import { readPlatformStore } from '@/lib/wazuh/platform-settings';
import { ARCHIVE_KINDS, ArchiveInputError, listArchive, saveEscalation, saveSnapshot, type ArchiveKind } from '@/lib/wazuh/report-archive';
import { archiveError, readJson } from './helpers';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  try {
    const kind = request.nextUrl.searchParams.get('kind') as ArchiveKind | null;
    const [items, { settings }, notify] = await Promise.all([listArchive(kind && ARCHIVE_KINDS.includes(kind) ? kind : undefined), readPlatformStore(), readNotificationStore()]);
    return jsonOk({ status: 'connected', items, dailyArchive: settings.dailyArchive, timezone: settings.timezone, orgName: settings.orgName, discordConfigured: Boolean(notify.settings.discord.webhookUrl) });
  } catch (error) {
    return archiveError(error, 'Report archive');
  }
}

// { type: 'snapshot', start, end, title? } or { type: 'escalation', start, end, minLevel, ruleIds, title, priority, summary, impact, recommendation }
export async function POST(request: NextRequest) {
  try {
    if (!isIndexerConfigured()) return jsonOk({ status: 'error', message: 'Wazuh Indexer is not configured' }, 503);
    const body = await readJson(request);
    if (body.type === 'snapshot') return jsonOk({ status: 'connected', item: await saveSnapshot(body) });
    if (body.type === 'escalation') return jsonOk({ status: 'connected', item: await saveEscalation(body) });
    throw new ArchiveInputError('type must be snapshot or escalation');
  } catch (error) {
    return archiveError(error, 'Saving the report');
  }
}
