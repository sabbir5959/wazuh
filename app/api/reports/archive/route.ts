import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { smtpStatus } from '@/lib/wazuh/mailer';
import { discordDelivery } from '@/lib/wazuh/notification-settings';
import { readPlatformStore } from '@/lib/wazuh/platform-settings';
import { ARCHIVE_KINDS, ArchiveInputError, listArchive, saveEscalation, saveSnapshot, type ArchiveKind } from '@/lib/wazuh/report-archive';
import { archiveError, readJson } from './helpers';
import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  try {
    const kind = request.nextUrl.searchParams.get('kind') as ArchiveKind | null;
    const [items, { settings }, discord] = await Promise.all([listArchive(kind && ARCHIVE_KINDS.includes(kind) ? kind : undefined), readPlatformStore(), discordDelivery()]);
    // What "Finish the day now" needs to know before it offers itself.
    const dailyEmail = { ready: smtpStatus().configured && settings.email.to.length > 0, recipients: settings.email.to };
    return jsonOk({ status: 'connected', items, dailyArchive: settings.dailyArchive, timezone: settings.timezone, orgName: settings.orgName, discordConfigured: Boolean(discord.webhookUrl), dailyEmail });
  } catch (error) {
    return archiveError(error, 'Report archive');
  }
}

// { type: 'snapshot', start, end, title? } or { type: 'escalation', start, end, minLevel, ruleIds, title, priority, summary, impact, recommendation }
export async function POST(request: NextRequest) {
  try {
    if (!isIndexerConfigured()) return jsonOk({ status: 'error', message: 'Wazuh Indexer is not configured' }, 503);
    const body = await readJson(request);
    if (body.type !== 'snapshot' && body.type !== 'escalation') throw new ArchiveInputError('type must be snapshot or escalation');

    const item = body.type === 'snapshot' ? await saveSnapshot(body) : await saveEscalation(body);
    const actor = await currentActor();
    await recordAudit({
      actor,
      category: 'reports',
      action: `report.${item.kind}`,
      summary: item.kind === 'escalation'
        ? `${actor} raised the escalation "${item.title}"`
        : `${actor} saved the report "${item.title}" to the archive`,
      target: item.id,
      outcome: 'ok',
      detail: { window: `${item.window.start} → ${item.window.end}`, ...(item.headline.priority ? { priority: item.headline.priority } : {}) }
    });
    return jsonOk({ status: 'connected', item });
  } catch (error) {
    return archiveError(error, 'Saving the report');
  }
}
