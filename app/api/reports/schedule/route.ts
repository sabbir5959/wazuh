import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { readStore as readNotificationStore } from '@/lib/wazuh/notification-settings';
import { currentSlot, periodMs, PlatformSettingsError, readPlatformStore, saveReportSchedule, type PlatformSettings } from '@/lib/wazuh/platform-settings';

import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

function nextSend(settings: PlatformSettings) {
  const schedule = settings.reportSchedule;
  if (!schedule.enabled) return null;
  const slot = currentSlot(schedule, settings.timezone);
  return slot ? new Date(slot.getTime() + periodMs(schedule.frequency)).toISOString() : null;
}

async function payload() {
  const [{ settings, state }, notify] = await Promise.all([readPlatformStore(), readNotificationStore()]);
  return { status: 'connected', schedule: settings.reportSchedule, timezone: settings.timezone, nextSend: nextSend(settings), runs: state.runs, discordConfigured: Boolean(notify.settings.discord.webhookUrl) };
}

export async function GET() {
  try {
    return jsonOk(await payload());
  } catch (error) {
    console.error('Report schedule error', error);
    return jsonOk({ status: 'error', message: 'Report schedule unavailable' }, 500);
  }
}

// Requiring a JSON content type makes browsers preflight cross-site writes, which this API never allows.
export async function PUT(request: NextRequest) {
  try {
    if (!request.headers.get('content-type')?.includes('application/json')) throw new PlatformSettingsError('Content-Type must be application/json');
    const body = await request.json().catch(() => { throw new PlatformSettingsError('Invalid JSON body'); });
    const store = await saveReportSchedule(body);
    const schedule = store.settings.reportSchedule;
    const actor = await currentActor();
    await recordAudit({
      actor,
      category: 'reports',
      action: 'report.schedule',
      summary: `${actor} ${schedule.enabled ? `turned the automatic ${schedule.frequency} Discord report on at ${schedule.hour}:00` : 'turned the automatic Discord report off'}`,
      target: 'discord-schedule',
      outcome: 'ok',
      detail: { enabled: schedule.enabled, frequency: schedule.frequency, hour: schedule.hour }
    });
    return jsonOk(await payload());
  } catch (error) {
    if (error instanceof PlatformSettingsError) return jsonOk({ status: 'error', message: error.message }, 400);
    console.error('Report schedule error', error);
    return jsonOk({ status: 'error', message: 'Could not save the schedule' }, 500);
  }
}
