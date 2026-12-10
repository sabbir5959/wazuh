import { isManagerConfigured, requestManager } from './manager-client';
import type {
  AgentHotfixRow,
  AgentInventoryKind,
  AgentInventoryPage,
  AgentPackageRow,
  AgentPortRow,
  AgentProcessRow
} from './types';

// Per-agent inventory from syscollector. The Device panel answers "what is this machine"; this
// answers the questions an analyst asks during an incident: what is installed, what is running,
// what is listening, and which patches a Windows box has.
//
// Everything here is a plain read of /syscollector/{agent_id}/..., paged and searched by the
// Manager itself — no Indexer, and nothing is written back to the agent.

type ApiList = {
  data?: {
    affected_items?: Array<Record<string, unknown>>;
    total_affected_items?: number;
  };
};

export const INVENTORY_PAGE_SIZE = 50;
const MAX_PAGE_SIZE = 200;

// Wazuh's own API refuses a longer search string, and a long one is never a real lookup.
const MAX_SEARCH = 64;

// Listening services that deserve a second look when they answer the network rather than loopback.
// Not a verdict — a prompt to check whether this machine is meant to offer it.
const NOTABLE_PORTS = new Map<number, string>([
  [21, 'FTP — credentials and files in clear text'],
  [23, 'Telnet — credentials in clear text'],
  [25, 'SMTP'],
  [69, 'TFTP — no authentication'],
  [135, 'Windows RPC'],
  [139, 'NetBIOS'],
  [445, 'SMB file sharing'],
  [1433, 'Microsoft SQL Server'],
  [1521, 'Oracle database'],
  [2375, 'Docker API — unauthenticated by default'],
  [3306, 'MySQL / MariaDB'],
  [3389, 'Remote Desktop'],
  [5432, 'PostgreSQL'],
  [5900, 'VNC'],
  [6379, 'Redis — no password by default'],
  [9200, 'Elasticsearch / Wazuh Indexer'],
  [11211, 'Memcached — no authentication'],
  [27017, 'MongoDB']
]);

const ANY_ADDRESS = new Set(['0.0.0.0', '::', '*', '']);
const LOOPBACK = /^(127\.|::1$|0:0:0:0:0:0:0:1$)/;

// A tcp6 socket on a v4 address is reported IPv4-mapped (::ffff:127.0.0.1). Judging reach on the
// raw string would call that loopback socket network-reachable, so strip the mapping first.
function plainAddress(value: string) {
  const mapped = value.match(/^::ffff:(.+)$/i);
  return mapped ? mapped[1] : value;
}

function str(source: Record<string, unknown>, key: string): string | null {
  const value = source[key];
  if (typeof value === 'string' && value.trim().length > 0) return value.trim();
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return null;
}

function num(source: Record<string, unknown>, key: string): number | null {
  const value = source[key];
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

function nested(source: Record<string, unknown>, key: string): Record<string, unknown> {
  const value = source[key];
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

// Syscollector has reported scan times as a nested object and as a flat field across versions.
function scanTimeOf(item: Record<string, unknown>): string | null {
  return str(nested(item, 'scan'), 'time') ?? str(item, 'scan_time');
}

function toPackage(item: Record<string, unknown>): AgentPackageRow {
  return {
    name: str(item, 'name') ?? 'Unnamed package',
    version: str(item, 'version'),
    architecture: str(item, 'architecture') ?? str(item, 'arch'),
    vendor: str(item, 'vendor'),
    format: str(item, 'format'),
    sizeBytes: num(item, 'size'),
    installTime: str(item, 'install_time'),
    location: str(item, 'location') ?? str(item, 'path')
  };
}

function toProcess(item: Record<string, unknown>): AgentProcessRow {
  return {
    pid: str(item, 'pid') ?? '?',
    ppid: str(item, 'ppid'),
    name: str(item, 'name') ?? 'Unnamed process',
    user: str(item, 'euser') ?? str(item, 'ruser') ?? str(item, 'suser'),
    state: str(item, 'state'),
    cmd: str(item, 'cmd'),
    startTime: str(item, 'start_time'),
    residentKb: num(item, 'resident'),
    threads: num(item, 'nlwp')
  };
}

function reachOf(localIp: string | null, state: string | null): AgentPortRow['reach'] {
  if ((state ?? '').toLowerCase() !== 'listening') return 'unknown';
  if (localIp === null) return 'network';
  const address = plainAddress(localIp);
  if (ANY_ADDRESS.has(address)) return 'network';
  if (LOOPBACK.test(address)) return 'local';
  return 'network';
}

function toPort(item: Record<string, unknown>): AgentPortRow {
  const local = nested(item, 'local');
  const remote = nested(item, 'remote');
  const localIp = str(local, 'ip') ?? str(item, 'local_ip');
  const localPort = num(local, 'port') ?? num(item, 'local_port');
  const state = str(item, 'state');
  const reach = reachOf(localIp, state);

  return {
    protocol: str(item, 'protocol'),
    localIp,
    localPort,
    remoteIp: str(remote, 'ip') ?? str(item, 'remote_ip'),
    remotePort: num(remote, 'port') ?? num(item, 'remote_port'),
    state,
    process: str(item, 'process'),
    pid: str(item, 'pid'),
    reach,
    notable: reach === 'network' && localPort !== null ? NOTABLE_PORTS.get(localPort) ?? null : null
  };
}

function toHotfix(item: Record<string, unknown>): AgentHotfixRow {
  return { hotfix: str(item, 'hotfix') ?? 'Unnamed hotfix', scanTime: scanTimeOf(item) };
}

// Default order per section. Sorting is done by the Manager so it holds across pages.
const SORT: Record<AgentInventoryKind, string> = {
  packages: '+name',
  processes: '+name',
  ports: '+local.port',
  hotfixes: '-hotfix'
};

const EMPTY_MESSAGE: Record<AgentInventoryKind, string> = {
  packages: 'No packages reported yet. The agent sends them after its first syscollector scan.',
  processes: 'No processes reported. Process collection may be switched off in this agent’s syscollector settings.',
  ports: 'No open ports reported. Port collection may be switched off in this agent’s syscollector settings.',
  hotfixes: 'No hotfixes reported. Wazuh collects these on Windows machines only.'
};

export type InventoryQuery = {
  agentId: string;
  kind: AgentInventoryKind;
  search?: string;
  offset?: number;
  limit?: number;
};

function clampedQuery(query: InventoryQuery) {
  const limit = Math.min(MAX_PAGE_SIZE, Math.max(1, Math.trunc(query.limit ?? INVENTORY_PAGE_SIZE)));
  const offset = Math.max(0, Math.trunc(query.offset ?? 0));
  const search = (query.search ?? '').trim().slice(0, MAX_SEARCH);
  return { limit, offset, search };
}

// A sort field the Manager rejects would hide the whole section, so fall back to its own order.
async function fetchSection(path: string, params: URLSearchParams, sort: string) {
  const withSort = new URLSearchParams(params);
  withSort.set('sort', sort);
  try {
    return await requestManager<ApiList>(`${path}?${withSort.toString()}`);
  } catch (error) {
    if (!(error instanceof Error) || !/\(400\)|\(1\d{3}\)/.test(error.message)) throw error;
    return requestManager<ApiList>(`${path}?${params.toString()}`);
  }
}

export async function getAgentInventory(query: InventoryQuery): Promise<AgentInventoryPage> {
  const { limit, offset, search } = clampedQuery(query);
  const base = {
    agentId: query.agentId,
    total: null,
    offset,
    limit,
    search,
    scanTime: null
  };

  if (!isManagerConfigured()) {
    return { ...base, status: 'demo', message: 'Demo / Not Connected', kind: query.kind, rows: [] } as AgentInventoryPage;
  }

  const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (search) params.set('search', search);

  let payload: ApiList;
  try {
    const response = await fetchSection(`/syscollector/${encodeURIComponent(query.agentId)}/${query.kind}`, params, SORT[query.kind]);
    payload = response.data;
  } catch (error) {
    // An agent that has never run this scan answers 404 — that is "nothing collected", not a fault.
    if (error instanceof Error && /\(404\)/.test(error.message)) {
      return { ...base, status: 'connected', message: EMPTY_MESSAGE[query.kind], kind: query.kind, rows: [] } as AgentInventoryPage;
    }
    return { ...base, status: 'error', message: 'Wazuh Manager unavailable', kind: query.kind, rows: [] } as AgentInventoryPage;
  }

  const items = payload.data?.affected_items ?? [];
  const total = typeof payload.data?.total_affected_items === 'number' ? payload.data.total_affected_items : null;
  const scanTime = items.map(scanTimeOf).find((value) => value !== null) ?? null;
  const meta = {
    ...base,
    total,
    scanTime,
    status: 'connected' as const,
    message: items.length === 0 && !search ? EMPTY_MESSAGE[query.kind] : ''
  };

  switch (query.kind) {
    case 'packages':
      return { ...meta, kind: 'packages', rows: items.map(toPackage) };
    case 'processes':
      return { ...meta, kind: 'processes', rows: items.map(toProcess) };
    case 'ports':
      return { ...meta, kind: 'ports', rows: items.map(toPort) };
    case 'hotfixes':
      return { ...meta, kind: 'hotfixes', rows: items.map(toHotfix) };
  }
}
