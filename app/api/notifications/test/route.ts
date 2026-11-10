import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { NotificationSettingsError, readStore, validateWebhook } from '@/lib/wazuh/notification-settings';
import { sendTestMessage } from '@/lib/wazuh/notifier';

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
    return result.ok ? jsonOk({ status: 'connected', ok: true }) : jsonOk({ status: 'error', message: result.error }, 502);
  } catch (error) {
    if (error instanceof NotificationSettingsError) return jsonOk({ status: 'error', message: error.message }, 400);
    console.error('Notification test error', error);
    return jsonOk({ status: 'error', message: 'Could not send the test message' }, 500);
  }
}
