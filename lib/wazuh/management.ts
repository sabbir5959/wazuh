import { alertsIndex, alertsSearchPath } from './indices';
import { isIndexerConfigured, requestIndexer } from './indexer-client';
import {
  getAgentsSummary,
  getDaemonCounters,
  getManagerDaemons,
  getManagerInfo,
  getManagerLogs,
  getManagerStatus,
  isManagerConfigured,
  type DaemonState,
  type ManagerLogLine
} from './manager-client';

/*
 * Wazuh platform health: is there room to store logs, are logs still being written, and does the
 * Discover page still find them? Every answer carries a reason and the command that fixes it, so an
 * analyst does not have to SSH into the manager to find out why the dashboard went quiet.
 *
 * Nothing here changes anything on the Wazuh side — all calls are reads.
 */

export type CheckStatus = 'ok' | 'warn' | 'error' | 'off';

export type HealthCheck = {
  key: string;
  name: string;
  status: CheckStatus;
  /** What was measured. */
  detail: string;
  /** Why it is not OK. */
  reason?: string;
  /** What to do about it. */
  remedy?: string;
};

export type DiskNode = {
  name: string;
  roles: string;
  totalBytes: number | null;
  usedBytes: number | null;
  freeBytes: number | null;
  percentUsed: number | null;
  heapPercent: number | null;
  cpuPercent: number | null;
  ramPercent: number | null;
  shards: number | null;
};

export type IndexRow = { index: string; health: string; status: string; docs: number | null; sizeBytes: number | null; readOnly: boolean };

export type Watermarks = { low: Threshold; high: Threshold; flood: Threshold };
export type Threshold = { raw: string; percent: number | null; minFreeBytes: number | null; fromDefaults: boolean };

export type StorageReport = {
  status: CheckStatus;
  detail: string;
  clusterName: string | null;
  clusterHealth: string | null;
  nodeCount: number | null;
  unassignedShards: number | null;
  totalBytes: number | null;
  usedBytes: number | null;
  freeBytes: number | null;
  percentUsed: number | null;
  watermarks: Watermarks;
  nodes: DiskNode[];
  indices: IndexRow[];
  indexCount: number;
  /** Newest index in the pattern — the one Wazuh is writing to right now. */
  writeIndex: string | null;
  writeIndexReadOnly: boolean;
  dataNodes: number | null;
  activeShards: number | null;
  activePrimaryShards: number | null;
  alertsBytes: number | null;
  alertsDocs: number | null;
  readOnlyIndices: string[];
  /** Average bytes added per day over the last week, and how long the usable headroom lasts. */
  bytesPerDay: number | null;
  daysLeft: number | null;
  /** Space still usable before the flood-stage watermark blocks writing. */
  headroomBytes: number | null;
  /** Space to free for the node to drop below the high watermark, where the indexer lifts the block. */
  freeToClearBytes: number | null;
};

export type Counter = { name: string; value: number };

export type IngestReport = {
  status: CheckStatus;
  detail: string;
  lastAlert: string | null;
  ageSeconds: number | null;
  totalDocs: number | null;
  counts: { last5m: number; last15m: number; last1h: number; last24h: number };
  perMinute: Array<{ time: string; count: number }>;
  perDay: Array<{ time: string; count: number }>;
  /** `required: false` marks the daemons a stock Wazuh leaves off, so the UI does not alarm on them. */
  daemons: Array<DaemonState & { required: boolean }>;
  /** Highlights pulled out of the daemon counters, when the Wazuh version reports them. */
  analysisd: {
    source: string;
    eventsReceived: number | null;
    eventsProcessed: number | null;
    eventsDropped: number | null;
    alertsWritten: number | null;
    archivesWritten: number | null;
    queues: Counter[];
    counters: Counter[];
  } | null;
  remoted: { source: string; eventCount: number | null; discarded: number | null; tcpSessions: number | null; queueUsage: number | null; counters: Counter[] } | null;
  errors: ManagerLogLine[];
  thresholds: { warnMinutes: number; errorMinutes: number };
};

export type DiscoverReport = {
  status: CheckStatus;
  detail: string;
  indexPattern: string;
  matchedIndices: number;
  timeField: string;
  timeFieldPresent: boolean;
  docsLast15m: number;
  docsLast24h: number;
  latest: { index: string | null; id: string | null; timestamp: string | null } | null;
};

export type AgentsReport = { status: CheckStatus; detail: string; total: number | null; active: number | null; disconnected: number | null; neverConnected: number | null; pending: number | null };

export type ManagementReport = {
  status: 'connected' | 'demo' | 'error';
  message: string;
  updatedAt: string;
  cachedAt: string;
  overall: { level: CheckStatus; headline: string; reasons: string[] };
  manager: { status: CheckStatus; detail: string; version: string | null; name: string | null; configured: boolean };
  storage: StorageReport;
  ingest: IngestReport;
  discover: DiscoverReport;
  agents: AgentsReport;
  checks: HealthCheck[];
};

// --- helpers ------------------------------------------------------------------------------------

const DEFAULT_WATERMARKS: Watermarks = {
  low: { raw: '85%', percent: 85, minFreeBytes: null, fromDefaults: true },
  high: { raw: '90%', percent: 90, minFreeBytes: null, fromDefaults: true },
  flood: { raw: '95%', percent: 95, minFreeBytes: null, fromDefaults: true }
};

const UNITS: Record<string, number> = { b: 1, kb: 1024, mb: 1024 ** 2, gb: 1024 ** 3, tb: 1024 ** 4, pb: 1024 ** 5 };

/** A watermark is either a percentage ("90%") or a minimum amount of free space ("10gb"). */
function parseThreshold(value: unknown, fallback: Threshold): Threshold {
  const raw = typeof value === 'string' ? value.trim() : typeof value === 'number' ? String(value) : '';
  if (!raw) return fallback;
  const percent = /^([\d.]+)\s*%$/.exec(raw);
  if (percent) return { raw, percent: Number(percent[1]), minFreeBytes: null, fromDefaults: false };
  const ratio = /^0?\.\d+$/.exec(raw);
  if (ratio) return { raw, percent: Number(raw) * 100, minFreeBytes: null, fromDefaults: false };
  const size = /^([\d.]+)\s*([kmgtp]?b)$/i.exec(raw);
  if (size) return { raw, percent: null, minFreeBytes: Number(size[1]) * (UNITS[size[2].toLowerCase()] ?? 1), fromDefaults: false };
  return { raw, percent: null, minFreeBytes: null, fromDefaults: false };
}

/** Whether a disk has crossed a watermark, whichever way the watermark is written. */
function crossed(threshold: Threshold, percentUsed: number | null, freeBytes: number | null) {
  if (threshold.percent != null && percentUsed != null) return percentUsed >= threshold.percent;
  if (threshold.minFreeBytes != null && freeBytes != null) return freeBytes <= threshold.minFreeBytes;
  return false;
}

const num = (value: unknown): number | null => {
  const parsed = typeof value === 'string' ? Number(value.trim()) : Number(value);
  return Number.isFinite(parsed) ? parsed : null;
};

const RANK: Record<CheckStatus, number> = { ok: 0, off: 0, warn: 1, error: 2 };
const worst = (statuses: CheckStatus[]): CheckStatus => statuses.reduce((top, item) => (RANK[item] > RANK[top] ? item : top), 'ok' as CheckStatus);

export function formatBytes(bytes: number | null | undefined) {
  if (bytes == null || !Number.isFinite(bytes)) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value >= 100 || unit === 0 ? Math.round(value) : value.toFixed(1)} ${units[unit]}`;
}

function minutesFromEnv(name: string, fallback: number) {
  const value = Number(process.env[name]);
  return Number.isFinite(value) && value > 0 ? value : fallback;
}

/** Picks a counter by matching the end of its flattened path, so both Wazuh stats shapes work. */
function pickCounter(counters: Record<string, number>, suffixes: string[]) {
  for (const suffix of suffixes) {
    const hit = Object.keys(counters).find((key) => key === suffix || key.endsWith(`.${suffix}`) || key.endsWith(`_${suffix}`));
    if (hit) return counters[hit];
  }
  return null;
}

const label = (path: string) => path.replace(/[._]/g, ' ').replace(/\b\w/g, (letter) => letter.toUpperCase());

/** Queue fill levels, normalised to 0–100 whether the manager reports a fraction or a percentage. */
function queueCounters(counters: Record<string, number>): Counter[] {
  return Object.entries(counters)
    .filter(([key]) => /queue[._]usage$|usage$/i.test(key) && /queue/i.test(key))
    .map(([key, value]) => ({ name: label(key.replace(/[._]usage$/i, '')), value: Math.round((value <= 1 ? value * 100 : value) * 10) / 10 }))
    .sort((a, b) => b.value - a.value);
}

// --- collection ---------------------------------------------------------------------------------

type CatNode = Record<string, string>;

async function storage(): Promise<StorageReport> {
  const pattern = alertsIndex();
  const empty: StorageReport = {
    status: 'off',
    detail: 'Wazuh Indexer is not configured',
    clusterName: null,
    clusterHealth: null,
    nodeCount: null,
    unassignedShards: null,
    totalBytes: null,
    usedBytes: null,
    freeBytes: null,
    percentUsed: null,
    watermarks: DEFAULT_WATERMARKS,
    nodes: [],
    indices: [],
    indexCount: 0,
    writeIndex: null,
    writeIndexReadOnly: false,
    dataNodes: null,
    activeShards: null,
    activePrimaryShards: null,
    alertsBytes: null,
    alertsDocs: null,
    readOnlyIndices: [],
    bytesPerDay: null,
    daysLeft: null,
    headroomBytes: null,
    freeToClearBytes: null
  };
  if (!isIndexerConfigured()) return empty;

  const [healthResult, nodesResult, indicesResult, settingsResult, blocksResult] = await Promise.allSettled([
    requestIndexer<{
      cluster_name?: string;
      status?: string;
      number_of_nodes?: number;
      number_of_data_nodes?: number;
      unassigned_shards?: number;
      active_shards?: number;
      active_primary_shards?: number;
    }>('/_cluster/health'),
    requestIndexer<CatNode[]>('/_cat/nodes?format=json&bytes=b&h=name,node.role,disk.total,disk.used,disk.avail,disk.used_percent,heap.percent,ram.percent,cpu,shards'),
    requestIndexer<CatNode[]>(`/_cat/indices/${encodeURIComponent(pattern)}?format=json&bytes=b&h=index,health,status,docs.count,store.size&expand_wildcards=all`),
    // Only the watermark block is returned (filter_path), so including defaults stays cheap.
    requestIndexer<Record<string, { cluster?: { routing?: { allocation?: { disk?: { watermark?: Record<string, unknown> } } } } }>>(
      '/_cluster/settings?include_defaults=true&filter_path=*.cluster.routing.allocation.disk.watermark'
    ),
    requestIndexer<Record<string, { settings?: Record<string, unknown> }>>(
      `/${encodeURIComponent(pattern)}/_settings/index.blocks.read_only_allow_delete?flat_settings=true&ignore_unavailable=true`
    )
  ]);

  if (healthResult.status === 'rejected' && nodesResult.status === 'rejected') {
    return { ...empty, status: 'error', detail: healthResult.reason instanceof Error ? healthResult.reason.message.slice(0, 180) : 'Indexer unreachable' };
  }

  const health = healthResult.status === 'fulfilled' ? healthResult.value : {};
  const catNodes = nodesResult.status === 'fulfilled' && Array.isArray(nodesResult.value) ? nodesResult.value : [];
  const catIndices = indicesResult.status === 'fulfilled' && Array.isArray(indicesResult.value) ? indicesResult.value : [];

  // Watermarks: transient beats persistent beats defaults.
  const settings = settingsResult.status === 'fulfilled' ? settingsResult.value : {};
  const watermarkFrom = (scope: string) => settings?.[scope]?.cluster?.routing?.allocation?.disk?.watermark ?? {};
  const overrides = { ...watermarkFrom('persistent'), ...watermarkFrom('transient') };
  const merged = { ...watermarkFrom('defaults'), ...overrides };
  const mark = (key: string, fallback: Threshold) => ({ ...parseThreshold(merged[key], fallback), fromDefaults: !(key in overrides) });
  const watermarks: Watermarks = {
    low: mark('low', DEFAULT_WATERMARKS.low),
    high: mark('high', DEFAULT_WATERMARKS.high),
    flood: mark('flood_stage', DEFAULT_WATERMARKS.flood)
  };

  const blocks = blocksResult.status === 'fulfilled' ? blocksResult.value : {};
  const readOnlyIndices = Object.entries(blocks ?? {})
    .filter(([, value]) => String(value?.settings?.['index.blocks.read_only_allow_delete'] ?? '') === 'true')
    .map(([name]) => name);

  const nodes: DiskNode[] = catNodes.map((node) => ({
    name: node.name ?? 'unknown',
    roles: node['node.role'] ?? '',
    totalBytes: num(node['disk.total']),
    usedBytes: num(node['disk.used']),
    freeBytes: num(node['disk.avail']),
    percentUsed: num(node['disk.used_percent']),
    heapPercent: num(node['heap.percent']),
    ramPercent: num(node['ram.percent']),
    cpuPercent: num(node.cpu),
    shards: num(node.shards)
  }));

  const sum = (pick: (node: DiskNode) => number | null) => {
    const values = nodes.map(pick).filter((value): value is number => value != null);
    return values.length ? values.reduce((total, value) => total + value, 0) : null;
  };
  const totalBytes = sum((node) => node.totalBytes);
  const usedBytes = sum((node) => node.usedBytes);
  const freeBytes = sum((node) => node.freeBytes);
  // The fullest node is what blocks writes, not the cluster average.
  const percentUsed = nodes.length
    ? Math.max(...nodes.map((node) => node.percentUsed ?? (node.totalBytes && node.usedBytes ? (node.usedBytes / node.totalBytes) * 100 : 0)))
    : null;
  const tightest = nodes.length ? nodes.reduce((top, node) => ((node.percentUsed ?? 0) > (top.percentUsed ?? 0) ? node : top)) : null;

  const indices: IndexRow[] = catIndices
    .map((row) => ({
      index: row.index ?? 'unknown',
      health: row.health ?? 'unknown',
      status: row.status ?? 'unknown',
      docs: num(row['docs.count']),
      sizeBytes: num(row['store.size']),
      readOnly: readOnlyIndices.includes(row.index ?? '')
    }))
    .sort((a, b) => (b.sizeBytes ?? 0) - (a.sizeBytes ?? 0));

  const alertsBytes = indices.length ? indices.reduce((total, row) => total + (row.sizeBytes ?? 0), 0) : null;
  const alertsDocs = indices.length ? indices.reduce((total, row) => total + (row.docs ?? 0), 0) : null;

  // Indices are named wazuh-alerts-4.x-YYYY.MM.DD, so the last one by name is today's.
  const openIndices = indices.filter((row) => row.status !== 'close').map((row) => row.index).sort();
  const writeIndex = openIndices.length ? openIndices[openIndices.length - 1] : null;
  const writeIndexReadOnly = writeIndex != null && readOnlyIndices.includes(writeIndex);

  const floodCrossed = crossed(watermarks.flood, percentUsed, tightest?.freeBytes ?? freeBytes);
  const highCrossed = crossed(watermarks.high, percentUsed, tightest?.freeBytes ?? freeBytes);
  const lowCrossed = crossed(watermarks.low, percentUsed, tightest?.freeBytes ?? freeBytes);
  // A single-node cluster is permanently yellow because replicas have nowhere to go: not a fault.
  const yellowIsNormal = health.status === 'yellow' && (health.number_of_data_nodes ?? nodes.length) <= 1;
  const status: CheckStatus = writeIndexReadOnly || floodCrossed || highCrossed || health.status === 'red'
    ? 'error'
    : lowCrossed || readOnlyIndices.length || (health.status === 'yellow' && !yellowIsNormal)
      ? 'warn'
      : 'ok';

  return {
    status,
    detail:
      percentUsed == null
        ? 'Disk usage is not reported by this indexer'
        : `${percentUsed.toFixed(1)}% of disk used${tightest && nodes.length > 1 ? ` on the fullest node (${tightest.name})` : ''} · ${formatBytes(freeBytes)} free of ${formatBytes(totalBytes)}`,
    clusterName: health.cluster_name ?? null,
    clusterHealth: health.status ?? null,
    nodeCount: health.number_of_nodes ?? (nodes.length || null),
    unassignedShards: health.unassigned_shards ?? null,
    totalBytes,
    usedBytes,
    freeBytes,
    percentUsed,
    watermarks,
    nodes,
    indices: indices.slice(0, 15),
    indexCount: indices.length,
    writeIndex,
    writeIndexReadOnly,
    dataNodes: health.number_of_data_nodes ?? (nodes.length || null),
    activeShards: health.active_shards ?? null,
    activePrimaryShards: health.active_primary_shards ?? null,
    alertsBytes,
    alertsDocs,
    readOnlyIndices,
    bytesPerDay: null,
    daysLeft: null,
    headroomBytes: headroom(watermarks.flood, tightest, { totalBytes, usedBytes }),
    freeToClearBytes: (() => {
      const over = headroom(watermarks.high, tightest, { totalBytes, usedBytes });
      return over == null ? null : Math.max(0, -over);
    })()
  };
}

/**
 * Bytes still available before `threshold` is crossed, measured on the fullest node (that is the one
 * the indexer acts on). Negative means the threshold is already behind us.
 */
function headroom(threshold: Threshold, node: DiskNode | null, cluster: { totalBytes: number | null; usedBytes: number | null }) {
  const total = node?.totalBytes ?? cluster.totalBytes;
  const used = node?.usedBytes ?? cluster.usedBytes;
  if (threshold.percent != null && total != null && used != null) return total * (threshold.percent / 100) - used;
  if (threshold.minFreeBytes != null) {
    const free = node?.freeBytes ?? (total != null && used != null ? total - used : null);
    return free == null ? null : free - threshold.minFreeBytes;
  }
  return null;
}

type AlertsWindows = {
  lastAlert: string | null;
  totalDocs: number | null;
  counts: { last5m: number; last15m: number; last1h: number; last24h: number };
  perMinute: Array<{ time: string; count: number }>;
  perDay: Array<{ time: string; count: number }>;
  latest: { index: string | null; id: string | null; timestamp: string | null; hasTimestamp: boolean } | null;
  error: string | null;
};

const TIME_FIELD = 'timestamp';

async function alertsWindows(): Promise<AlertsWindows> {
  const blank: AlertsWindows = {
    lastAlert: null,
    totalDocs: null,
    counts: { last5m: 0, last15m: 0, last1h: 0, last24h: 0 },
    perMinute: [],
    perDay: [],
    latest: null,
    error: null
  };
  if (!isIndexerConfigured()) return { ...blank, error: 'Wazuh Indexer is not configured' };

  const now = Date.now();
  try {
    const [windows, newest] = await Promise.all([
      // Counts and the ingest shape of the last hour / day.
      requestIndexer<{
        hits?: { total?: { value?: number } | number };
        aggregations?: {
          w5m?: { doc_count?: number };
          w15m?: { doc_count?: number };
          w1h?: { doc_count?: number };
          w24h?: { doc_count?: number };
          per_minute?: { buckets?: Array<{ key_as_string?: string; doc_count?: number }> };
          per_day?: { buckets?: Array<{ key_as_string?: string; doc_count?: number }> };
        };
      }>(alertsSearchPath(), {
        size: 0,
        track_total_hits: true,
        query: { range: { [TIME_FIELD]: { gte: 'now-7d' } } },
        aggs: {
          w5m: { filter: { range: { [TIME_FIELD]: { gte: 'now-5m' } } } },
          w15m: { filter: { range: { [TIME_FIELD]: { gte: 'now-15m' } } } },
          w1h: { filter: { range: { [TIME_FIELD]: { gte: 'now-1h' } } } },
          w24h: { filter: { range: { [TIME_FIELD]: { gte: 'now-24h' } } } },
          per_minute: {
            filter: { range: { [TIME_FIELD]: { gte: 'now-1h' } } },
            aggs: {
              buckets: {
                date_histogram: { field: TIME_FIELD, fixed_interval: '1m', min_doc_count: 0, extended_bounds: { min: now - 3_600_000, max: now } }
              }
            }
          },
          per_day: { date_histogram: { field: TIME_FIELD, calendar_interval: '1d', min_doc_count: 0 } }
        }
      }),
      // The newest document in the whole pattern, however old it is.
      requestIndexer<{
        hits?: { total?: { value?: number } | number; hits?: Array<{ _index?: string; _id?: string; _source?: Record<string, unknown> }> };
      }>(alertsSearchPath(), {
        size: 1,
        track_total_hits: true,
        sort: [{ [TIME_FIELD]: { order: 'desc', unmapped_type: 'date' } }]
      })
    ]);

    const perMinuteRaw =
      (windows.aggregations?.per_minute as { buckets?: { buckets?: Array<{ key_as_string?: string; doc_count?: number }> } } | undefined)?.buckets?.buckets ??
      windows.aggregations?.per_minute?.buckets ??
      [];
    const hit = newest.hits?.hits?.[0];
    const source = hit?._source ?? {};
    const lastAlert = typeof source[TIME_FIELD] === 'string' ? (source[TIME_FIELD] as string) : null;

    return {
      lastAlert,
      totalDocs: typeof newest.hits?.total === 'number' ? newest.hits.total : newest.hits?.total?.value ?? null,
      counts: {
        last5m: windows.aggregations?.w5m?.doc_count ?? 0,
        last15m: windows.aggregations?.w15m?.doc_count ?? 0,
        last1h: windows.aggregations?.w1h?.doc_count ?? 0,
        last24h: windows.aggregations?.w24h?.doc_count ?? 0
      },
      perMinute: perMinuteRaw.map((bucket) => ({ time: bucket.key_as_string ?? '', count: bucket.doc_count ?? 0 })),
      perDay: (windows.aggregations?.per_day?.buckets ?? []).map((bucket) => ({ time: bucket.key_as_string ?? '', count: bucket.doc_count ?? 0 })),
      latest: hit ? { index: hit._index ?? null, id: hit._id ?? null, timestamp: typeof source[TIME_FIELD] === 'string' ? (source[TIME_FIELD] as string) : null, hasTimestamp: TIME_FIELD in source } : null,
      error: null
    };
  } catch (error) {
    return { ...blank, error: error instanceof Error ? error.message.slice(0, 200) : 'Alert query failed' };
  }
}

// --- report -------------------------------------------------------------------------------------

async function build(): Promise<ManagementReport> {
  const [managerStatus, managerInfo, daemons, analysisd, remoted, logs, agents, disk, alerts] = await Promise.all([
    getManagerStatus(),
    getManagerInfo().catch(() => ({ version: null, name: null, type: null })),
    getManagerDaemons().catch(() => [] as DaemonState[]),
    getDaemonCounters('analysisd').catch(() => null),
    getDaemonCounters('remoted').catch(() => null),
    getManagerLogs('error', 15).catch(() => [] as ManagerLogLine[]),
    getAgentsSummary().catch(() => null),
    storage(),
    alertsWindows()
  ]);

  const now = Date.now();
  const thresholds = { warnMinutes: minutesFromEnv('WAZUH_INGEST_WARN_MINUTES', 15), errorMinutes: minutesFromEnv('WAZUH_INGEST_ERROR_MINUTES', 60) };
  const ageSeconds = alerts.lastAlert ? Math.max(0, Math.round((now - Date.parse(alerts.lastAlert)) / 1000)) : null;

  // Daily growth from whole days only: the first and last bucket of the window are partial.
  const fullDays = alerts.perDay.slice(1, -1);
  const docsPerDay = fullDays.length >= 2 ? fullDays.reduce((total, day) => total + day.count, 0) / fullDays.length : null;
  const bytesPerDoc = disk.alertsBytes != null && disk.alertsDocs ? disk.alertsBytes / disk.alertsDocs : null;
  const bytesPerDay = docsPerDay != null && bytesPerDoc != null ? docsPerDay * bytesPerDoc : null;
  // Writing stops at the flood-stage watermark, so that — not an empty disk — is the end of the runway.
  const daysLeft = bytesPerDay && bytesPerDay > 0 && disk.headroomBytes != null ? Math.floor(Math.max(0, disk.headroomBytes) / bytesPerDay) : null;
  // The index of the newest document beats the name-sorted guess when alerts are flowing.
  const writeIndex = alerts.latest?.index ?? disk.writeIndex;
  const storageReport: StorageReport = {
    ...disk,
    writeIndex,
    writeIndexReadOnly: writeIndex != null && disk.readOnlyIndices.includes(writeIndex),
    bytesPerDay,
    daysLeft
  };

  const analysisdReport: IngestReport['analysisd'] = analysisd
    ? {
        source: analysisd.source,
        eventsReceived: pickCounter(analysisd.counters, ['events_received', 'received', 'events.received']),
        eventsProcessed: pickCounter(analysisd.counters, ['events_processed', 'processed', 'total_events_decoded']),
        eventsDropped: pickCounter(analysisd.counters, ['events_dropped', 'dropped', 'dropped_events']),
        alertsWritten: pickCounter(analysisd.counters, ['alerts_written', 'alerts']),
        archivesWritten: pickCounter(analysisd.counters, ['archives_written', 'archives']),
        queues: queueCounters(analysisd.counters),
        counters: Object.entries(analysisd.counters).map(([name, value]) => ({ name: label(name), value })).sort((a, b) => a.name.localeCompare(b.name))
      }
    : null;

  const remotedReport: IngestReport['remoted'] = remoted
    ? {
        source: remoted.source,
        eventCount: pickCounter(remoted.counters, ['evt_count', 'event_count', 'received_bytes']),
        discarded: pickCounter(remoted.counters, ['discarded_count', 'discarded']),
        tcpSessions: pickCounter(remoted.counters, ['tcp_sessions', 'sessions']),
        queueUsage: (() => {
          const used = pickCounter(remoted.counters, ['queue_size']);
          const total = pickCounter(remoted.counters, ['total_queue_size']);
          return used != null && total ? Math.round((used / total) * 1000) / 10 : null;
        })(),
        counters: Object.entries(remoted.counters).map(([name, value]) => ({ name: label(name), value })).sort((a, b) => a.name.localeCompare(b.name))
      }
    : null;

  const stopped = daemons.filter((daemon) => daemon.status !== 'running' && EXPECTED_DAEMONS.includes(daemon.name));
  const stoppedCritical = stopped.filter((daemon) => CRITICAL_DAEMONS.includes(daemon.name));
  const optionalOff = daemons.filter((daemon) => daemon.status !== 'running' && !EXPECTED_DAEMONS.includes(daemon.name));

  const ingestStatus: CheckStatus = !isManagerConfigured() && !isIndexerConfigured()
    ? 'off'
    : alerts.error || ageSeconds == null || ageSeconds > thresholds.errorMinutes * 60 || stoppedCritical.length
      ? 'error'
      : ageSeconds > thresholds.warnMinutes * 60 || (analysisdReport?.eventsDropped ?? 0) > 0 || stopped.length
        ? 'warn'
        : 'ok';

  const ingest: IngestReport = {
    status: ingestStatus,
    detail: alerts.error
      ? alerts.error
      : alerts.lastAlert
        ? `Last alert indexed ${describeAge(ageSeconds)} · ${alerts.counts.last15m.toLocaleString()} in the last 15 minutes, ${alerts.counts.last1h.toLocaleString()} in the last hour`
        : 'No alert has ever been indexed in this index pattern',
    lastAlert: alerts.lastAlert,
    ageSeconds,
    totalDocs: alerts.totalDocs,
    counts: alerts.counts,
    perMinute: alerts.perMinute,
    perDay: alerts.perDay,
    daemons: daemons.map((daemon) => ({ ...daemon, required: EXPECTED_DAEMONS.includes(daemon.name) })),
    analysisd: analysisdReport,
    remoted: remotedReport,
    errors: logs,
    thresholds
  };

  const discover: DiscoverReport = {
    status: 'ok',
    detail: '',
    indexPattern: alertsIndex(),
    matchedIndices: disk.indexCount,
    timeField: TIME_FIELD,
    timeFieldPresent: alerts.latest ? alerts.latest.hasTimestamp : false,
    docsLast15m: alerts.counts.last15m,
    docsLast24h: alerts.counts.last24h,
    latest: alerts.latest ? { index: alerts.latest.index, id: alerts.latest.id, timestamp: alerts.latest.timestamp } : null
  };

  const agentsReport: AgentsReport = agents && agents.status === 'connected'
    ? {
        status: (agents.active ?? 0) === 0 ? 'error' : (agents.disconnected ?? 0) > 0 ? 'warn' : 'ok',
        detail: `${agents.active ?? 0} of ${agents.total ?? 0} agents active${agents.disconnected ? ` · ${agents.disconnected} disconnected` : ''}${agents.neverConnected ? ` · ${agents.neverConnected} never connected` : ''}`,
        total: agents.total,
        active: agents.active,
        disconnected: agents.disconnected,
        neverConnected: agents.neverConnected,
        pending: agents.pending
      }
    : { status: 'off', detail: 'Agent list unavailable', total: null, active: null, disconnected: null, neverConnected: null, pending: null };

  const checks = diagnose({ managerStatus, managerInfo, storage: storageReport, ingest, discover, agents: agentsReport, stopped, stoppedCritical, optionalOff, alertsError: alerts.error });
  // Discover gets its verdict from its own check, so the panel and the checklist never disagree.
  const discoverCheck = checks.find((check) => check.key === 'discover');
  discover.status = discoverCheck?.status ?? 'ok';
  discover.detail = discoverCheck?.detail ?? '';

  const level = worst(checks.map((check) => check.status));
  const reasons = checks.filter((check) => check.status === 'warn' || check.status === 'error').map((check) => check.reason ?? check.detail);
  const configured = isManagerConfigured() || isIndexerConfigured();

  return {
    status: !configured ? 'demo' : level === 'error' ? 'error' : 'connected',
    message: !configured ? 'Demo / Not Connected' : level === 'ok' ? 'Wazuh is healthy' : `${reasons.length} issue${reasons.length === 1 ? '' : 's'} need attention`,
    updatedAt: new Date().toISOString(),
    cachedAt: new Date().toISOString(),
    overall: {
      level,
      headline: !configured
        ? 'Wazuh is not configured'
        : level === 'error'
          ? 'Logging is broken — act now'
          : level === 'warn'
            ? 'Wazuh is working, with warnings'
            : 'Storage and log writing are healthy',
      reasons
    },
    manager: {
      status: managerStatus.status === 'connected' ? 'ok' : managerStatus.status === 'demo' ? 'off' : 'error',
      detail: managerStatus.status === 'connected' ? `Wazuh ${managerInfo.version ?? ''} API reachable`.replace('  ', ' ') : managerStatus.message,
      version: managerInfo.version,
      name: managerInfo.name,
      configured: isManagerConfigured()
    },
    storage: storageReport,
    ingest,
    discover,
    agents: agentsReport,
    checks
  };
}

/** "45m" / "11h 36m" / "2d 3h" — a gap is quoted to an analyst, not to a machine. */
export function formatGap(minutes: number) {
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours}h${minutes % 60 ? ` ${minutes % 60}m` : ''}`;
  const days = Math.floor(hours / 24);
  return `${days}d${hours % 24 ? ` ${hours % 24}h` : ''}`;
}

export function describeAge(seconds: number | null) {
  if (seconds == null) return 'never';
  if (seconds < 90) return `${seconds}s ago`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 90) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  return hours < 48 ? `${hours}h ago` : `${Math.round(hours / 24)}d ago`;
}

// --- diagnosis ----------------------------------------------------------------------------------

/** Daemons that must run for alerts to be produced at all. */
const CRITICAL_DAEMONS = ['wazuh-analysisd', 'wazuh-remoted', 'wazuh-db'];
/**
 * Daemons a working manager runs. Everything else Wazuh ships (agentlessd, csyslogd, dbd, maild,
 * reportd, clusterd on a single node) is off in a stock install, so it is reported as a note
 * instead of a warning — otherwise the badge would warn forever on a healthy manager.
 */
const EXPECTED_DAEMONS = [
  ...CRITICAL_DAEMONS,
  'wazuh-modulesd',
  'wazuh-execd',
  'wazuh-logcollector',
  'wazuh-syscheckd',
  'wazuh-monitord',
  'wazuh-apid'
];

/*
 * Turns the measurements into a verdict per area. Every non-OK check answers two questions: why is
 * it failing, and what do I run to fix it. The wording names the real Wazuh component so the reason
 * can be pasted straight into a ticket.
 */
function diagnose(input: {
  managerStatus: { status: 'connected' | 'demo' | 'error'; message: string };
  managerInfo: { version: string | null; name: string | null; type: string | null };
  storage: StorageReport;
  ingest: IngestReport;
  discover: DiscoverReport;
  agents: AgentsReport;
  stopped: DaemonState[];
  stoppedCritical: DaemonState[];
  optionalOff: DaemonState[];
  alertsError: string | null;
}): HealthCheck[] {
  const { managerStatus, managerInfo, storage: disk, ingest, discover, agents, stopped, stoppedCritical, optionalOff, alertsError } = input;
  const checks: HealthCheck[] = [];
  const pattern = discover.indexPattern;
  const percent = disk.percentUsed;
  const fullest = disk.nodes.length ? disk.nodes.reduce((top, node) => ((node.percentUsed ?? 0) > (top.percentUsed ?? 0) ? node : top)) : null;

  // 1 — Manager API.
  checks.push({
    key: 'manager-api',
    name: 'Wazuh Manager API',
    status: managerStatus.status === 'connected' ? 'ok' : managerStatus.status === 'demo' ? 'off' : 'error',
    detail: managerStatus.status === 'connected' ? `Reachable · Wazuh ${managerInfo.version ?? 'unknown version'}${managerInfo.name ? ` (${managerInfo.name})` : ''}` : managerStatus.message,
    reason: managerStatus.status === 'error' ? `The dashboard cannot reach the Wazuh Manager API, so daemon state, agent state and manager logs cannot be read: ${managerStatus.message}` : undefined,
    remedy: managerStatus.status === 'error'
      ? 'On the manager host: systemctl status wazuh-manager · check WAZUH_MANAGER_URL, WAZUH_API_USERNAME and WAZUH_API_PASSWORD in the server environment · confirm port 55000 is open from this dashboard.'
      : managerStatus.status === 'demo'
        ? 'Set WAZUH_MANAGER_URL, WAZUH_API_USERNAME and WAZUH_API_PASSWORD, then restart the dashboard.'
        : undefined
  });

  // 2 — Manager daemons: analysisd writes the alerts, remoted receives them, wazuh-db stores state.
  if (ingest.daemons.length) {
    const names = stopped.map((daemon) => `${daemon.name} (${daemon.status})`).join(', ');
    checks.push({
      key: 'manager-daemons',
      name: 'Manager daemons',
      status: stoppedCritical.length ? 'error' : stopped.length ? 'warn' : 'ok',
      detail: stopped.length
        ? `Stopped: ${names}`
        : `All ${EXPECTED_DAEMONS.filter((name) => ingest.daemons.some((daemon) => daemon.name === name)).length} required daemons running${optionalOff.length ? ` · ${optionalOff.length} optional daemon(s) off by default: ${optionalOff.map((daemon) => daemon.name).join(', ')}` : ''}`,
      reason: stoppedCritical.length
        ? `${names} is not running. ${stoppedCritical.some((daemon) => daemon.name === 'wazuh-analysisd') ? 'wazuh-analysisd is the daemon that matches rules and writes alerts.json — while it is down no alert is written at all.' : 'wazuh-remoted receives agent events and wazuh-db keeps agent state — events are lost while they are down.'}`
        : stopped.length
          ? `${names} is not running. This does not stop alerting, but the features it serves are unavailable.`
          : undefined,
      remedy: stopped.length ? 'On the manager host: systemctl restart wazuh-manager · then tail /var/ossec/logs/ossec.log for the start-up error.' : undefined
    });
  }

  // 3 — Indexer cluster: a red cluster means some shards cannot take writes.
  if (disk.clusterHealth) {
    const red = disk.clusterHealth === 'red';
    const singleNode = (disk.dataNodes ?? 1) <= 1;
    const yellowIsNormal = disk.clusterHealth === 'yellow' && singleNode;
    checks.push({
      key: 'indexer-cluster',
      name: 'Indexer cluster',
      status: red ? 'error' : disk.clusterHealth === 'yellow' && !yellowIsNormal ? 'warn' : 'ok',
      detail: `Cluster ${disk.clusterName ?? ''} is ${disk.clusterHealth} · ${disk.nodeCount ?? '?'} node(s) · ${disk.activePrimaryShards ?? '?'} primary shards active${disk.unassignedShards ? ` · ${disk.unassignedShards} unassigned replica shard(s)` : ''}${yellowIsNormal ? ' — yellow is expected on a single node, replicas have nowhere to go' : ''}`.replace('  ', ' '),
      reason: red
        ? `The indexer cluster is red: at least one primary shard is unassigned, so writes to the indices on that shard fail and those alerts never appear in Discover.${disk.unassignedShards ? ` ${disk.unassignedShards} shard(s) are unassigned.` : ''}`
        : disk.clusterHealth === 'yellow' && !yellowIsNormal
          ? 'The cluster is yellow on a multi-node cluster: replica shards are unassigned, so there is no redundancy and a node loss would lose alerts. Writes still work.'
          : undefined,
      remedy: red ? 'Check why shards cannot be allocated: GET /_cluster/allocation/explain · free disk if the node is above the flood-stage watermark · systemctl status wazuh-indexer.' : undefined
    });
  }

  // 4 — Disk space, measured against the watermarks the indexer actually uses.
  if (disk.status !== 'off') {
    const floodHit = disk.writeIndexReadOnly || crossed(disk.watermarks.flood, percent, fullest?.freeBytes ?? disk.freeBytes);
    const staleBlocks = disk.readOnlyIndices.length > 0 && !disk.writeIndexReadOnly;
    const highHit = crossed(disk.watermarks.high, percent, fullest?.freeBytes ?? disk.freeBytes);
    const lowHit = crossed(disk.watermarks.low, percent, fullest?.freeBytes ?? disk.freeBytes);
    const where = fullest && disk.nodes.length > 1 ? ` on node ${fullest.name}` : '';
    checks.push({
      key: 'storage-disk',
      name: 'Indexer storage',
      status: disk.status === 'error' && !disk.clusterHealth ? 'error' : floodHit || highHit ? 'error' : lowHit || staleBlocks ? 'warn' : 'ok',
      detail: percent == null ? disk.detail : `${percent.toFixed(1)}% used${where} · ${formatBytes(disk.freeBytes)} free of ${formatBytes(disk.totalBytes)} · watermarks ${disk.watermarks.low.raw}/${disk.watermarks.high.raw}/${disk.watermarks.flood.raw}`,
      reason: disk.writeIndexReadOnly
        ? `Log writing is blocked: the current index ${disk.writeIndex} is read-only${disk.readOnlyIndices.length > 1 ? `, along with ${disk.readOnlyIndices.length - 1} older one(s)` : ''}, so no new alert can be stored. The indexer sets that flag when a node crosses the flood-stage watermark (${disk.watermarks.flood.raw}) and lifts it only once the node is back below the high watermark (${disk.watermarks.high.raw}). The node is ${percent?.toFixed(1)}% full${where}, ${highHit ? `still above ${disk.watermarks.high.raw}, so the block stays until about ${formatBytes(disk.freeToClearBytes)} is freed.` : `already below ${disk.watermarks.high.raw} — the block should have been lifted and has to be cleared by hand.`}`
        : floodHit
          ? `Disk is ${percent?.toFixed(1)}% full${where}, at or past the flood-stage watermark (${disk.watermarks.flood.raw}). The indexer is about to make the alert indices read-only, which stops log writing completely.`
          : highHit
            ? `Disk is ${percent?.toFixed(1)}% full${where}, past the high watermark (${disk.watermarks.high.raw}). The indexer stops allocating new shards here and starts moving shards away; new daily indices may fail to be created.`
            : lowHit
              ? `Disk is ${percent?.toFixed(1)}% full${where}, past the low watermark (${disk.watermarks.low.raw}). Nothing is broken yet, but the indexer will not place new shards on this node.${staleBlocks ? ` ${disk.readOnlyIndices.length} older index(es) are still read-only from an earlier disk-full event.` : ''}`
              : staleBlocks
                ? `${disk.readOnlyIndices.length} older index(es) are still marked read-only from an earlier disk-full event. Today's index (${disk.writeIndex ?? 'unknown'}) is writable, so logging works, but the leftover flag stays until it is cleared.`
                : undefined,
      remedy: floodHit || highHit || lowHit || staleBlocks
        ? [
            disk.freeToClearBytes
              ? `Free about ${formatBytes(disk.freeToClearBytes)} on the indexer node: delete or snapshot the oldest ${pattern} indices (the list below is sorted by size).`
              : `Delete or snapshot the oldest ${pattern} indices.`,
            disk.readOnlyIndices.length
              ? `Then clear the write block: PUT /${pattern}/_settings {"index.blocks.read_only_allow_delete": null}`
              : '',
            'Shorten retention in the Wazuh index management policy, or add disk, so it does not come back.'
          ].filter(Boolean).join(' · ')
        : undefined
    });

    // 5 — How long the remaining space lasts at the current ingest rate.
    // Only a forecast while there is headroom and writing still works; otherwise the check above
    // already says what is wrong, and a runway in days would read as reassurance.
    if (disk.daysLeft != null && (disk.headroomBytes ?? 0) > 0 && !disk.writeIndexReadOnly) {
      checks.push({
        key: 'storage-growth',
        name: 'Storage runway',
        status: disk.daysLeft < 7 ? 'error' : disk.daysLeft < 21 ? 'warn' : 'ok',
        detail: `Growing ${formatBytes(disk.bytesPerDay)}/day · ${formatBytes(disk.headroomBytes)} usable before the ${disk.watermarks.flood.raw} flood stage lasts about ${disk.daysLeft} day(s)`,
        reason: disk.daysLeft < 21
          ? `At the current rate (${formatBytes(disk.bytesPerDay)} of alerts per day) the ${formatBytes(disk.headroomBytes)} left before the flood-stage watermark runs out in about ${disk.daysLeft} day(s), and log writing stops then.`
          : undefined,
        remedy: disk.daysLeft < 21 ? 'Reduce retention, or add disk before the runway ends. Noisy rules are the usual cause — see Rules & Noise Analysis.' : undefined
      });
    }
  }

  // 6 — Is the manager still writing alerts? Queue pressure and dropped events are the early signs.
  const analysisd = ingest.analysisd;
  if (analysisd) {
    const dropped = analysisd.eventsDropped ?? 0;
    const processed = analysisd.eventsProcessed ?? analysisd.eventsReceived;
    const hotQueue = analysisd.queues.find((queue) => queue.value >= 80);
    checks.push({
      key: 'log-write',
      name: 'Manager log writing (analysisd)',
      status: (hotQueue?.value ?? 0) >= 95 ? 'error' : dropped > 0 || hotQueue ? 'warn' : processed === 0 && (agents.active ?? 0) > 0 ? 'warn' : 'ok',
      detail: `Since analysisd started: ${processed?.toLocaleString() ?? '—'} events processed · ${analysisd.alertsWritten?.toLocaleString() ?? '—'} alerts written · ${dropped.toLocaleString()} dropped${analysisd.queues.length ? ` · busiest queue now ${analysisd.queues[0].name} at ${analysisd.queues[0].value}%` : ''}`,
      reason: dropped > 0
        ? `analysisd has dropped ${dropped.toLocaleString()} events since it started: its queues filled up faster than rules could be matched, and those logs were never written anywhere — they are gone, not delayed. The counter is cumulative, so this may have happened during an earlier spike rather than right now.`
        : hotQueue
          ? `The ${hotQueue.name} queue inside analysisd is ${hotQueue.value}% full. Once it reaches 100% the manager starts dropping events.`
          : processed === 0 && (agents.active ?? 0) > 0
            ? `analysisd has processed 0 events since it started even though ${agents.active} agent(s) are active, so nothing is arriving to be written.`
            : undefined,
      remedy: dropped > 0 || hotQueue
        ? 'Raise analysisd queue size and workers in /var/ossec/etc/ossec.conf (<analysisd><queue_size> and <global><analysisd_threads>) · silence the noisiest rules · give the manager more CPU.'
        : processed === 0 && (agents.active ?? 0) > 0
          ? 'Check that agents can reach the manager on 1514/udp-tcp, and look for errors from wazuh-remoted in /var/ossec/logs/ossec.log.'
          : undefined
    });
  }

  // 7 — Did those alerts reach the indexer? This is where Filebeat usually breaks.
  const age = ingest.ageSeconds;
  const minutes = age == null ? null : Math.round(age / 60);
  const managerWriting = (analysisd?.alertsWritten ?? 0) > 0 || (analysisd?.eventsProcessed ?? 0) > 0;
  const ingestBroken = alertsError != null || age == null || minutes! >= ingest.thresholds.errorMinutes;
  const ingestSlow = !ingestBroken && minutes! >= ingest.thresholds.warnMinutes;
  checks.push({
    key: 'indexer-ingest',
    name: 'Alerts reaching the Indexer',
    status: disk.status === 'off' ? 'off' : ingestBroken ? 'error' : ingestSlow ? 'warn' : 'ok',
    detail: alertsError
      ? alertsError
      : age == null
        ? `No document in ${pattern} at all`
        : `Last alert ${describeAge(age)} · 5m: ${ingest.counts.last5m.toLocaleString()} · 15m: ${ingest.counts.last15m.toLocaleString()} · 1h: ${ingest.counts.last1h.toLocaleString()}`,
    reason: !ingestBroken && !ingestSlow
      ? undefined
      : alertsError
        ? `The alert query itself failed, so the dashboard cannot read ${pattern}: ${alertsError}`
        : age == null
          ? `${pattern} contains no alert document. Either the index pattern is wrong, or no alert has ever been shipped from the manager to the indexer.`
          : stoppedCritical.length
            ? `Nothing new has been indexed for ${formatGap(minutes!)} because ${stoppedCritical.map((daemon) => daemon.name).join(', ')} is not running on the manager.`
            : disk.readOnlyIndices.length
              ? `Nothing new has been indexed for ${formatGap(minutes!)}: the indexer is refusing writes on ${disk.writeIndex ?? 'the current alert index'} because the disk filled up. The manager keeps writing alerts.json normally and Filebeat keeps retrying, so most of the gap is shipped once the block is lifted — but alerts rotated out of alerts.json before that are not recovered.`
              : (agents.active ?? 0) === 0 && agents.total != null
                ? `Nothing new has been indexed for ${formatGap(minutes!)} because no agent is connected, so there are no events to turn into alerts.`
                : managerWriting
                  ? `The manager is still processing events and writing alerts, but nothing has reached the indexer for ${formatGap(minutes!)}. The break is in the shipping step between them — Filebeat on the manager host reads /var/ossec/logs/alerts/alerts.json and sends it to the indexer.`
                  : `Nothing has been indexed for ${formatGap(minutes!)}. The manager is not reporting any processed events either, so the logs are stopping before the indexer.`,
    remedy: !ingestBroken && !ingestSlow
      ? undefined
      : disk.writeIndexReadOnly
        ? `Fix the storage first — nothing else will restore indexing: free${disk.freeToClearBytes ? ` about ${formatBytes(disk.freeToClearBytes)}` : ' space'} on the indexer node, then clear the block with PUT /${pattern}/_settings {"index.blocks.read_only_allow_delete": null}. Once it is gone Filebeat resumes where it stopped and backfills the gap; if nothing arrives within a couple of minutes, restart filebeat on the manager.`
        : stoppedCritical.length
          ? `Start the stopped daemon first: systemctl restart wazuh-manager on the manager host.`
          : managerWriting
            ? 'On the manager host: filebeat test output · systemctl status filebeat · tail /var/log/filebeat/filebeat · confirm /var/ossec/logs/alerts/alerts.json is still growing. A quiet environment overnight can also explain a gap — check the ingest chart below before raising an incident.'
            : 'Check agent connectivity (1514/tcp-udp to the manager) and /var/ossec/logs/ossec.log for remoted errors.'
  });

  // 8 — Would Discover show anything? Same index pattern and time field the Discover page uses.
  const noIndex = discover.matchedIndices === 0;
  const noTimeField = discover.latest != null && !discover.timeFieldPresent;
  checks.push({
    key: 'discover',
    name: 'Discover / All Logs visibility',
    status: disk.status === 'off' ? 'off' : noIndex || noTimeField ? 'error' : discover.docsLast15m === 0 ? (discover.docsLast24h === 0 ? 'error' : 'warn') : 'ok',
    detail: noIndex
      ? `Index pattern ${pattern} matches no index`
      : `${pattern} · ${discover.matchedIndices} index(es) · time field "${discover.timeField}" · 15m: ${discover.docsLast15m.toLocaleString()} docs · 24h: ${discover.docsLast24h.toLocaleString()} docs`,
    reason: noIndex
      ? `The dashboard searches ${pattern}, and the indexer has no index matching it. Discover and every alert page will stay empty whatever time range is chosen.`
      : noTimeField
        ? `Documents in ${pattern} have no "${discover.timeField}" field, so every time filter excludes them and Discover shows nothing even though documents exist.`
        : discover.docsLast24h === 0
          ? `Discover finds no document in the last 24 hours, so an analyst opening All Logs sees an empty table. The newest document is ${describeAge(age)}.`
          : discover.docsLast15m === 0
            ? ingestBroken || ingestSlow
              ? `Discover shows nothing for recent time ranges because indexing has stopped (see "Alerts reaching the Indexer"). The ${discover.docsLast24h.toLocaleString()} alerts stored before it stopped are still searchable over a wider range.`
              : `Discover's short default window is empty: there is no alert in the last 15 minutes, though ${discover.docsLast24h.toLocaleString()} arrived in the last 24 hours. Analysts must widen the time range to see data.`
            : undefined,
    remedy: noIndex
      ? `Check the index name in the indexer (GET /_cat/indices?v) and set WAZUH_ALERTS_INDEX if it differs from ${pattern}; the Wazuh default is wazuh-alerts-*.`
      : noTimeField
        ? 'Reapply the Wazuh index template (wazuh) so timestamp is mapped as a date, then let a new daily index be created.'
        : discover.docsLast15m === 0 && discover.docsLast24h > 0
          ? ingestBroken || ingestSlow
            ? 'Nothing to fix in Discover itself — restore indexing first, then recent ranges fill in again.'
            : 'Nothing to fix in the indexer — open All Logs with a wider range (24h) to confirm.'
          : undefined
  });

  // 9 — Agents: no agent means no logs, however healthy the rest is.
  if (agents.status !== 'off') {
    checks.push({
      key: 'agents',
      name: 'Agents reporting',
      status: agents.status,
      detail: agents.detail,
      reason: (agents.active ?? 0) === 0
        ? 'No agent is connected to the manager, so no endpoint log is being collected at all.'
        : (agents.disconnected ?? 0) > 0
          ? `${agents.disconnected} agent(s) are disconnected: their endpoints are producing no logs, and alerts for them simply stop without an error anywhere.`
          : undefined,
      remedy: (agents.active ?? 0) === 0 || (agents.disconnected ?? 0) > 0
        ? 'Open Agents to see which endpoints stopped · on the endpoint: systemctl status wazuh-agent · confirm 1514 and 1515 reach the manager.'
        : undefined
    });
  }

  return checks;
}

// --- cache --------------------------------------------------------------------------------------

// Several tabs plus the header badge poll this; a short shared cache keeps the load on Wazuh flat.
const CACHE_MS = 25_000;
type CacheEntry = { at: number; report: ManagementReport };
const shared = globalThis as typeof globalThis & { __wazuhManagement?: { entry: CacheEntry | null; inflight: Promise<ManagementReport> | null } };
shared.__wazuhManagement ??= { entry: null, inflight: null };

export async function getManagementReport({ fresh = false }: { fresh?: boolean } = {}): Promise<ManagementReport> {
  const state = shared.__wazuhManagement!;
  if (!fresh && state.entry && Date.now() - state.entry.at < CACHE_MS) {
    return { ...state.entry.report, cachedAt: new Date(state.entry.at).toISOString() };
  }
  if (!fresh && state.inflight) return state.inflight;

  const work = build()
    .then((report) => {
      state.entry = { at: Date.now(), report };
      return report;
    })
    .finally(() => {
      state.inflight = null;
    });
  state.inflight = work;
  return work;
}

/** Drops the shared cache so the next read reflects a repair action that just ran. */
export function invalidateManagementCache() {
  const state = shared.__wazuhManagement!;
  state.entry = null;
  state.inflight = null;
}

export type ManagementPulse = { level: CheckStatus; headline: string; issues: number; areas: string[]; updatedAt: string };

/** The small version for the header badge: a level and the names of the failing areas, no detail. */
export async function getManagementPulse(): Promise<ManagementPulse> {
  const report = await getManagementReport();
  const failing = report.checks.filter((check) => check.status === 'warn' || check.status === 'error');
  return {
    level: report.overall.level,
    headline: report.overall.headline,
    issues: failing.length,
    areas: failing.map((check) => check.name),
    updatedAt: report.updatedAt
  };
}
