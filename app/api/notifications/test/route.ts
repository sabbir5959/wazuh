import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { NotificationSettingsError, readStore, validateWebhook } from '@/lib/wazuh/notification-settings';
import { sendTestMessage } from '@/lib/wazuh/notifier';
import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

// Sends a test message to the webhook typed in the form, or to the saved one when the field is empty.
export async function POST(request: NextRequest) {
  try {
    if (!request.headers.get('content-type')?.includes('application/json')) throw new NotificationSettingsError('Content-Type must be application/json');
    const body = (await request.json().catch(() => ({}))) as { webhookUrl?: string };
    const { settings } = await readStore();
    const webhookUrl = body.webhookUrl?.trim() ? validateWebhook(body.webhookUrl) : settings.discord.webhookUrl;
    if (!webhookUrl) throw new NotificationSettingsError('Paste a Discord webhook URL first');
    const result = await sendTestMessage(webhookUrl, settings);
    const actor = await currentActor();
    await recordAudit({
      actor,
      category: 'notifications',
      action: 'notifications.test',
      summary: result.ok ? `${actor} sent a test message to Discord` : `${actor} tried to send a test message to Discord and it failed`,
      target: 'discord',
      outcome: result.ok ? 'ok' : 'error',
      ...(result.ok ? {} : { detail: { error: result.error ?? 'unknown' } })
    });
    return result.ok ? jsonOk({ status: 'connected', ok: true }) : jsonOk({ status: 'error', message: result.error }, 502);
  } catch (error) {
    if (error instanceof NotificationSettingsError) return jsonOk({ status: 'error', message: error.message }, 400);
    console.error('Notification test error', error);
    return jsonOk({ status: 'error', message: 'Could not send the test message' }, 500);
  }
}
