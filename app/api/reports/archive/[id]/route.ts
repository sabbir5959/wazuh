import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { readStore as readNotificationStore } from '@/lib/wazuh/notification-settings';
import { getPlatformSettings } from '@/lib/wazuh/platform-settings';
import { deleteArchived, getArchived } from '@/lib/wazuh/report-archive';
import { archiveError } from '../helpers';
import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

type Context = { params: Promise<{ id: string }> };

export async function GET(_request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    const [record, settings, notify] = await Promise.all([getArchived(id), getPlatformSettings(), readNotificationStore()]);
    return jsonOk({ status: 'connected', record, org: { orgName: settings.orgName, timezone: settings.timezone }, discordConfigured: Boolean(notify.settings.discord.webhookUrl) });
  } catch (error) {
    return archiveError(error, 'Loading the report');
  }
}

export async function DELETE(_request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    // Read the title before it is gone, so the record names the report and not just its id.
    const record = await getArchived(id).catch(() => null);
    await deleteArchived(id);
    const actor = await currentActor();
    await recordAudit({
      actor,
      category: 'reports',
      action: 'report.delete',
      summary: `${actor} deleted the archived report "${record?.title ?? id}"`,
      target: id,
      outcome: 'ok',
      ...(record ? { detail: { kind: record.kind, createdBy: record.createdBy } } : {})
    });
    return jsonOk({ status: 'connected', ok: true });
  } catch (error) {
    return archiveError(error, 'Deleting the report');
  }
}
