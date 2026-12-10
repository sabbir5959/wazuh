import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { NotificationSettingsError, publicSettings, readStore, saveSettings } from '@/lib/wazuh/notification-settings';
import { estimateVolume } from '@/lib/wazuh/notifier';
import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const { settings, state } = await readStore();
    const estimate = isIndexerConfigured() ? await estimateVolume(settings.mutedRules).catch(() => null) : null;
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), settings: publicSettings(settings), state: { lastCheckedAt: state.lastCheckedAt, log: state.log }, estimate });
  } catch (error) {
    console.error('Notification settings error', error);
    return jsonOk({ status: 'error', message: 'Notification settings unavailable' }, 500);
  }
}

// Requiring a JSON content type makes browsers preflight cross-site writes, which this API never allows.
export async function PUT(request: NextRequest) {
  try {
    if (!request.headers.get('content-type')?.includes('application/json')) throw new NotificationSettingsError('Content-Type must be application/json');
    const body = await request.json().catch(() => { throw new NotificationSettingsError('Invalid JSON body'); });
    const before = (await readStore().catch(() => null))?.settings ?? null;
    const settings = await saveSettings(body);
    const after = (await readStore().catch(() => null))?.settings ?? null;
    const actor = await currentActor();
    // The webhook URL is a secret, so the record says whether it changed, never what it is.
    await recordAudit({
      actor,
      category: 'notifications',
      action: 'notifications.settings',
      summary: `${actor} saved the Discord alert settings — delivery ${settings.discord.enabled ? 'on' : 'off'}, level ${settings.minLevel}+, ${settings.cooldownMinutes} min cooldown`,
      target: 'discord',
      outcome: 'ok',
      detail: {
        enabled: settings.discord.enabled,
        minLevel: settings.minLevel,
        cooldownMinutes: settings.cooldownMinutes,
        mutedRules: settings.mutedRules.length,
        webhookChanged: before && after ? before.discord.webhookUrl !== after.discord.webhookUrl : null
      }
    });
    return jsonOk({ status: 'connected', settings });
  } catch (error) {
    if (error instanceof NotificationSettingsError) return jsonOk({ status: 'error', message: error.message }, 400);
    console.error('Notification settings error', error);
    return jsonOk({ status: 'error', message: 'Could not save notification settings' }, 500);
  }
}
