import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { findIntegration, newConnection } from '@/lib/wazuh/integration-catalog';
import { NotificationSettingsError, blockedReason, readStore, validateConnection } from '@/lib/wazuh/notification-settings';
import { sendTestMessage } from '@/lib/wazuh/notifier';
import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

// Sends one sample alert through a connection, using the values typed into the form; a credential
// left empty falls back to the saved one, so a test can be run without retyping it. A connection
// that has not been saved yet can be tested too.
export async function POST(request: NextRequest) {
  try {
    if (!request.headers.get('content-type')?.includes('application/json')) throw new NotificationSettingsError('Content-Type must be application/json');
    const input = (await request.json().catch(() => ({}))) as Record<string, unknown>;

    const { connections } = await readStore();
    const saved = connections.find((item) => item.id === String(input.id ?? ''));
    const def = findIntegration(String(saved?.type ?? input.type ?? ''));
    if (!def) throw new NotificationSettingsError('Unknown integration');

    // Conditions are not needed to try a message out, so the test is not blocked on them; the
    // credentials are, since there is nowhere to send without them.
    const connection = validateConnection(def, { ...input, enabled: false }, saved ?? newConnection(def, 'draft'));
    const missing = def.fields.filter((field) => field.required && !connection.settings[field.key]).map((field) => field.label);
    if (missing.length) throw new NotificationSettingsError(`Fill in ${missing.join(' and ')} first`);

    const result = await sendTestMessage(connection);
    const actor = await currentActor();
    await recordAudit({
      actor,
      category: 'notifications',
      action: 'notifications.test',
      summary: result.ok
        ? `${actor} sent a test message to ${def.name} ("${connection.name}")`
        : `${actor} tried to send a test message to ${def.name} ("${connection.name}") and it failed`,
      target: `${def.id}:${connection.id}`,
      outcome: result.ok ? 'ok' : 'error',
      ...(result.ok ? {} : { detail: { error: result.error } })
    });
    return result.ok
      ? jsonOk({ status: 'connected', ok: true, blockedBy: blockedReason(def, connection) })
      : jsonOk({ status: 'error', message: result.error }, 502);
  } catch (error) {
    if (error instanceof NotificationSettingsError) return jsonOk({ status: 'error', message: error.message }, 400);
    console.error('Notification test error', error);
    return jsonOk({ status: 'error', message: 'Could not send the test message' }, 500);
  }
}
