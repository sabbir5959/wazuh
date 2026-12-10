import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getArchived, markSent } from '@/lib/wazuh/report-archive';
import { sendArchivedToDiscord } from '@/lib/wazuh/report-delivery';
import { archiveError, readJson } from '../../helpers';
import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

type Context = { params: Promise<{ id: string }> };

export async function POST(request: NextRequest, { params }: Context) {
  try {
    await readJson(request);
    const { id } = await params;
    const record = await getArchived(id);
    const result = await sendArchivedToDiscord(record);
    const actor = await currentActor();
    await recordAudit({
      actor,
      category: 'reports',
      action: 'report.discord',
      summary: result.ok
        ? `${actor} posted the report "${record.title}" to Discord`
        : `${actor} tried to post the report "${record.title}" to Discord and it failed`,
      target: id,
      outcome: result.ok ? 'ok' : 'error',
      ...(result.ok ? {} : { detail: { error: result.error ?? 'unknown' } })
    });
    if (!result.ok) return jsonOk({ status: 'error', message: result.error }, 502);
    return jsonOk({ status: 'connected', item: await markSent(id, 'discord') });
  } catch (error) {
    return archiveError(error, 'Sending the report');
  }
}
