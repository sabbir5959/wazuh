import { access, constants } from 'node:fs/promises';
import path from 'node:path';
import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { geoipDatabases } from '@/lib/wazuh/geoip';
import { isIndexerConfigured, requestIndexer } from '@/lib/wazuh/indexer-client';
import { feedStatuses } from '@/lib/wazuh/intel-feeds';
import { getAgentsSummary, getClusterNodes, getManagerInfo, getManagerStatus } from '@/lib/wazuh/manager-client';
import { readStore as readNotificationStore } from '@/lib/wazuh/notification-settings';
import { PlatformSettingsError, readPlatformStore, saveGeneralSettings } from '@/lib/wazuh/platform-settings';
import packageJson from '@/package.json';

import { alertsSearchPath } from '@/lib/wazuh/indices';
export const dynamic = 'force-dynamic';

type Check = { status: 'ok' | 'warn' | 'error' | 'off'; detail: string };

const safe = async <T,>(work: () => Promise<T>): Promise<T | null> => {
  try {
    return await work();
  } catch {
    return null;
  }
};

async function indexerHealth(): Promise<Check & { lastAlert: string | null; nodes: number | null }> {
  if (!isIndexerConfigured()) return { status: 'off', detail: 'Not configured', lastAlert: null, nodes: null };
  try {
    const [health, latest] = await Promise.all([
      requestIndexer<{ status?: string; number_of_nodes?: number; cluster_name?: string }>('/_cluster/health'),
      requestIndexer<{ aggregations?: { last?: { value_as_string?: string } } }>(alertsSearchPath(), { size: 0, aggs: { last: { max: { field: 'timestamp' } } } })
    ]);
    const lastAlert = latest.aggregations?.last?.value_as_string ?? null;
    const stale = lastAlert ? Date.now() - Date.parse(lastAlert) > 15 * 60_000 : true;
    const color = health.status ?? 'unknown';
    return {
      status: color === 'red' ? 'error' : color === 'yellow' || stale ? 'warn' : 'ok',
      detail: `Cluster ${health.cluster_name ?? ''} is ${color}${stale ? ' · no alerts indexed in the last 15 minutes' : ''}`.replace('  ', ' '),
      lastAlert,
      nodes: health.number_of_nodes ?? null
    };
  } catch (error) {
    return { status: 'error', detail: error instanceof Error ? error.message.slice(0, 160) : 'Unreachable', lastAlert: null, nodes: null };
  }
}

async function dataDirCheck(): Promise<Check> {
  const dir = process.env.INCIDENTS_DATA_DIR?.trim() || path.join(process.cwd(), 'data');
  try {
    await access(dir, constants.W_OK);
    return { status: 'ok', detail: `${dir} is writable` };
  } catch {
    return { status: 'warn', detail: `${dir} does not exist yet or is not writable; it is created on the first save` };
  }
}

async function health() {
  const [manager, info, nodes, agents, indexer, geoip, notify, dataDir] = await Promise.all([
    getManagerStatus(),
    safe(getManagerInfo),
    safe(getClusterNodes),
    safe(getAgentsSummary),
    indexerHealth(),
    geoipDatabases(),
    safe(readNotificationStore),
    dataDirCheck()
  ]);
  const disconnected = agents?.disconnected ?? 0;
  const discord = notify?.settings.discord;
  return {
    app: { version: packageJson.version, node: process.version },
    manager: {
      status: manager.status === 'connected' ? 'ok' : manager.status === 'demo' ? 'off' : 'error',
      detail: manager.status === 'connected' ? `Wazuh ${info?.version ?? ''} API reachable`.replace('  ', ' ') : manager.message,
      version: info?.version ?? null,
      nodes: nodes ?? []
    },
    indexer,
    agents: agents && agents.status === 'connected'
      ? { status: disconnected ? 'warn' : 'ok', detail: `${agents.active ?? 0} of ${agents.total ?? 0} active${disconnected ? ` · ${disconnected} disconnected` : ''}${agents.neverConnected ? ` · ${agents.neverConnected} never connected` : ''}` }
      : { status: 'off', detail: 'Unavailable' },
    geoip: {
      status: geoip.every((item) => item.present) ? 'ok' : geoip.some((item) => item.present) ? 'warn' : 'off',
      detail: geoip.every((item) => item.present) ? 'GeoLite2 City and ASN databases loaded' : 'GeoLite2 databases missing; maps and countries are unavailable',
      databases: geoip
    },
    feeds: feedStatuses().map((feed) => ({ name: feed.label, configured: feed.configured, envVar: feed.envVar, signup: feed.signup })),
    discord: {
      status: discord?.enabled ? 'ok' : discord?.webhookUrl ? 'warn' : 'off',
      detail: discord?.enabled ? `Alert delivery on (level ${notify?.settings.minLevel}+)` : discord?.webhookUrl ? 'Webhook saved, delivery turned off' : 'Not set up'
    },
    dataDir
  } satisfies Record<string, unknown>;
}

export async function GET() {
  try {
    const [{ settings }, status] = await Promise.all([readPlatformStore(), health()]);
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), settings, health: status });
  } catch (error) {
    console.error('Settings error', error);
    return jsonOk({ status: 'error', message: 'Settings unavailable' }, 500);
  }
}

// Requiring a JSON content type makes browsers preflight cross-site writes, which this API never allows.
export async function PUT(request: NextRequest) {
  try {
    if (!request.headers.get('content-type')?.includes('application/json')) throw new PlatformSettingsError('Content-Type must be application/json');
    const body = await request.json().catch(() => { throw new PlatformSettingsError('Invalid JSON body'); });
    return jsonOk({ status: 'connected', settings: await saveGeneralSettings(body) });
  } catch (error) {
    if (error instanceof PlatformSettingsError) return jsonOk({ status: 'error', message: error.message }, 400);
    console.error('Settings error', error);
    return jsonOk({ status: 'error', message: 'Could not save settings' }, 500);
  }
}
