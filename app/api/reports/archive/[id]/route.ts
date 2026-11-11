import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { readStore as readNotificationStore } from '@/lib/wazuh/notification-settings';
import { getPlatformSettings } from '@/lib/wazuh/platform-settings';
import { deleteArchived, getArchived } from '@/lib/wazuh/report-archive';
import { archiveError } from '../helpers';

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
    await deleteArchived(id);
    return jsonOk({ status: 'connected', ok: true });
  } catch (error) {
    return archiveError(error, 'Deleting the report');
  }
}
