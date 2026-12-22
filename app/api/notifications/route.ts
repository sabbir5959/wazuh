import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { estimateVolume } from '@/lib/wazuh/alert-groups';
import type { Connection, IntegrationDef } from '@/lib/wazuh/integration-catalog';
import {
  NotificationSettingsError,
  createConnection,
  deleteConnection,
  publicConnections,
  readStore,
  updateConnection
} from '@/lib/wazuh/notification-settings';
import { smtpStatus } from '@/lib/wazuh/mailer';
import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    const store = await readStore();
    const estimate = isIndexerConfigured() ? await estimateVolume().catch(() => null) : null;
    return jsonOk({
      status: 'connected',
      updatedAt: new Date().toISOString(),
      connections: publicConnections(store),
      state: { lastCheckedAt: store.state.lastCheckedAt, log: store.state.log },
      estimate,
      // What the server itself can do, so the page never offers a destination it cannot deliver on.
      server: { smtp: smtpStatus().configured, indexer: isIndexerConfigured() }
    });
  } catch (error) {
    console.error('Notification settings error', error);
    return jsonOk({ status: 'error', message: 'Notification settings unavailable' }, 500);
  }
}

// Requiring a JSON content type makes browsers preflight cross-site writes, which this API never allows.
async function body(request: NextRequest) {
  if (!request.headers.get('content-type')?.includes('application/json')) throw new NotificationSettingsError('Content-Type must be application/json');
  return request.json().catch(() => {
    throw new NotificationSettingsError('Invalid JSON body');
  });
}

// Credentials are secrets, so the record says whether they changed, never what they are.
async function record(def: IntegrationDef, connection: Connection, previous: Connection | null) {
  const actor = await currentActor();
  const credentialsChanged = def.fields
    .filter((field) => field.kind === 'secret')
    .some((field) => (previous?.settings[field.key] ?? '') !== (connection.settings[field.key] ?? ''));
  await recordAudit({
    actor,
    category: 'notifications',
    action: previous ? 'notifications.settings' : 'notifications.create',
    summary: `${actor} ${previous ? 'saved' : 'added'} the ${def.name} connection "${connection.name}" — delivery ${connection.enabled ? 'on' : 'off'}, level ${connection.minLevel}+, ${connection.cooldownMinutes} min cooldown`,
    target: `${def.id}:${connection.id}`,
    outcome: 'ok',
    detail: {
      enabled: connection.enabled,
      minLevel: connection.minLevel,
      cooldownMinutes: connection.cooldownMinutes,
      ruleIds: connection.ruleIds.length,
      groups: connection.groups.length,
      mutedRules: connection.mutedRules.length,
      customFormat: Boolean(connection.template),
      credentialsChanged
    }
  });
}

function failed(error: unknown, what: string) {
  if (error instanceof NotificationSettingsError) return jsonOk({ status: 'error', message: error.message }, 400);
  console.error('Notification settings error', error);
  return jsonOk({ status: 'error', message: what }, 500);
}

/** Adds a connection. */
export async function POST(request: NextRequest) {
  try {
    const { def, connection } = await createConnection(await body(request));
    await record(def, connection, null);
    return jsonOk({ status: 'connected', id: connection.id, connections: publicConnections(await readStore()) });
  } catch (error) {
    return failed(error, 'Could not add the connection');
  }
}

/** Saves an existing connection. */
export async function PUT(request: NextRequest) {
  try {
    const { def, connection, previous } = await updateConnection(await body(request));
    await record(def, connection, previous);
    return jsonOk({ status: 'connected', id: connection.id, connections: publicConnections(await readStore()) });
  } catch (error) {
    return failed(error, 'Could not save the connection');
  }
}

/** Removes a connection and the delivery state behind it. */
export async function DELETE(request: NextRequest) {
  try {
    const id = request.nextUrl.searchParams.get('id') ?? '';
    const connection = await deleteConnection(id);
    const actor = await currentActor();
    await recordAudit({
      actor,
      category: 'notifications',
      action: 'notifications.delete',
      summary: `${actor} removed the ${connection.type} connection "${connection.name}"`,
      target: `${connection.type}:${connection.id}`,
      outcome: 'ok'
    });
    return jsonOk({ status: 'connected', connections: publicConnections(await readStore()) });
  } catch (error) {
    return failed(error, 'Could not remove the connection');
  }
}
