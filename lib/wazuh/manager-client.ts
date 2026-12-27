import type { AgentDevice, AgentNetworkInterface, AgentRow, AgentSummary, AgentStatus, ClusterNode } from './types';
import { buildBasicAuthHeader, buildBearerAuthHeader, requestJson, requestRaw } from './http-client';

export type ManagerRequestResult<T> = {
  data: T;
  status: number;
  /** The unparsed body, for endpoints that answer with XML rather than JSON. */
  text: string;
};

const authCache = {
  token: '',
  expiresAt: 0
};

function getManagerConfig() {
  const baseUrl = process.env.WAZUH_MANAGER_URL?.trim();
  const username = process.env.WAZUH_API_USERNAME?.trim();
  const password = process.env.WAZUH_API_PASSWORD?.trim();
  const serverName = process.env.WAZUH_MANAGER_SERVER_NAME?.trim() || process.env.WAZUH_TLS_SERVER_NAME?.trim();

  return { baseUrl, username, password, serverName };
}

function isConfigured() {
  const config = getManagerConfig();
  return Boolean(config.baseUrl && config.username && config.password);
}

async function authenticate(): Promise<string> {
  const config = getManagerConfig();
  if (!config.baseUrl || !config.username || !config.password) {
    throw new Error('Wazuh Manager not configured');
  }

  if (authCache.token && Date.now() < authCache.expiresAt) {
    return authCache.token;
  }

  const response = await requestJson<{ data?: { token?: string } }>(
    `${config.baseUrl.replace(/\/$/, '')}/security/user/authenticate`,
    {
      method: 'POST',
      headers: {
        Authorization: buildBasicAuthHeader(config.username, config.password)
      },
      serverName: config.serverName
    }
  );

  if (response.status < 200 || response.status >= 300) {
    throw new Error(`Manager authentication failed (${response.status}): ${response.text.slice(0, 200)}`);
  }

  const token = response.data.data?.token;
  if (!token) {
    throw new Error('Manager authentication response did not include a token');
  }

  authCache.token = token;
  authCache.expiresAt = Date.now() + 10 * 60 * 1000;
  return token;
}

// Exported so modules that only read one Manager endpoint (SCA, for example) can live in their own
// file instead of growing this one; authentication and token refresh stay here.
export async function requestManager<T>(path: string, init?: RequestInit, retry = true): Promise<ManagerRequestResult<T>> {
  const config = getManagerConfig();
  if (!config.baseUrl) {
    throw new Error('Wazuh Manager not configured');
  }

  const token = await authenticate();
  const method = init?.method === 'POST' || init?.method === 'PUT' || init?.method === 'DELETE' ? init.method : 'GET';
  const response = await requestJson<T>(`${config.baseUrl.replace(/\/$/, '')}${path}`, {
    method,
    headers: {
      Authorization: buildBearerAuthHeader(token),
      'Content-Type': 'application/json',
      ...(init?.headers as Record<string, string> | undefined ?? {})
    },
    body: typeof init?.body === 'string' ? init.body : undefined,
    serverName: config.serverName
  });

  if (response.status === 401 && retry) {
    authCache.token = '';
    authCache.expiresAt = 0;
    return requestManager<T>(path, init, false);
  }

  if (response.status < 200 || response.status >= 300) {
    throw new Error(`Manager request failed (${response.status}): ${response.text.slice(0, 200)}`);
  }

  return { data: response.data, status: response.status, text: response.text };
}

/**
 * Like requestManager, but hands back the body unparsed. The ruleset file endpoints answer with the
 * XML itself when raw=true, and parsing that as JSON throws before the text can be looked at.
 */
export async function requestManagerText(path: string): Promise<{ status: number; text: string }> {
  const config = getManagerConfig();
  if (!config.baseUrl) throw new Error('Wazuh Manager not configured');
  const token = await authenticate();
  const response = await requestRaw(`${config.baseUrl.replace(/\/$/, '')}${path}`, {
    method: 'GET',
    headers: { Authorization: buildBearerAuthHeader(token), Accept: 'application/xml, application/json' },
    serverName: config.serverName
  });
  if (response.status < 200 || response.status >= 300) {
    throw new Error(`Manager request failed (${response.status}): ${response.text.slice(0, 200)}`);
  }
  return { status: response.status, text: response.text };
}

function pickFirstString(source: Record<string, unknown>, keys: string[]) {
  for (const key of keys) {
    const value = source[key];
    if (typeof value === 'string' && value.trim().length > 0) {
      return value;
    }
    if (typeof value === 'number' && Number.isFinite(value)) {
      return String(value);
    }
  }

  return 'N/A';
}

function parseAgentStatus(value: string | null | undefined): AgentStatus {
  const normalized = (value ?? '').toLowerCase();

  if (normalized === 'active' || normalized === 'disconnected' || normalized === 'never_connected' || normalized === 'pending') {
    return normalized;
  }

  return 'unknown';
}

function optionalString(source: Record<string, unknown>, keys: string[]) {
  const value = pickFirstString(source, keys);
  return value === 'N/A' ? undefined : value;
}

// Wazuh reports never-connected agents with a far-future keepalive placeholder.
function realDate(value: string | undefined) {
  if (!value) return null;
  const year = new Date(value).getFullYear();
  return Number.isFinite(year) && year < 3000 ? value : null;
}

function mapAgentItem(item: Record<string, unknown>): AgentRow {
  const os = (item.os as Record<string, unknown> | undefined) ?? {};

  const osName = optionalString(os, ['name']);
  const osPlatform = optionalString(os, ['platform']);
  const osVersion = optionalString(os, ['version']);
  const groups = Array.isArray(item.group) ? item.group.filter((group): group is string => typeof group === 'string') : [];

  return {
    id: pickFirstString(item, ['id']),
    name: pickFirstString(item, ['name']),
    ip: pickFirstString(item, ['ip', 'registerIP']),
    status: parseAgentStatus(pickFirstString(item, ['status'])),
    version: optionalString(item, ['version']),
    os: [osName, osVersion].filter(Boolean).join(' ') || undefined,
    osName,
    osPlatform,
    osVersion,
    groups,
    lastKeepalive: realDate(optionalString(item, ['lastKeepAlive', 'lastKeepalive'])),
    registerDate: realDate(optionalString(item, ['dateAdd'])),
    registerIp: optionalString(item, ['registerIP']),
    nodeName: optionalString(item, ['node_name']),
    alertCount: null
  };
}

export async function getManagerStatus(): Promise<{ status: 'connected' | 'demo' | 'error'; message: string }> {
  if (!isConfigured()) {
    return { status: 'demo', message: 'Demo / Not Connected' };
  }

  try {
    await requestManager('/manager/status');
    return { status: 'connected', message: 'Wazuh Manager connected' };
  } catch (error) {
    return { status: 'error', message: error instanceof Error ? error.message : 'Wazuh Manager unavailable' };
  }
}

export async function getActiveAgentCount(): Promise<number | null> {
  if (!isConfigured()) {
    return null;
  }

  const response = await requestManager<{ data?: { total_affected_items?: number } }>('/agents?status=active&limit=1');
  return response.data.data?.total_affected_items ?? null;
}

export async function getClusterNodes(): Promise<ClusterNode[]> {
  if (!isConfigured()) {
    return [];
  }

  const response = await requestManager<{
    data?: {
      affected_items?: Array<{
        name?: string;
        ip?: string;
        status?: string;
        type?: string;
      }>;
    };
  }>('/cluster/nodes');

  return (response.data.data?.affected_items ?? []).map((node) => ({
    name: node.name ?? 'N/A',
    ip: node.ip ?? 'N/A',
    status: node.status ?? 'unknown',
    role: node.type ?? 'N/A'
  }));
}

export async function getAgentsSummary(): Promise<AgentSummary> {
  if (!isConfigured()) {
    return {
      status: 'demo',
      message: 'Demo / Not Connected',
      updatedAt: new Date().toISOString(),
      total: null,
      active: null,
      disconnected: null,
      neverConnected: null,
      pending: null,
      items: []
    };
  }

  const pageSize = 500;
  const rawItems: Array<Record<string, unknown>> = [];
  let total = 0;

  // Page through every registered agent (capped) so status counts and the inventory stay consistent.
  do {
    const response = await requestManager<{ data?: { total_affected_items?: number; affected_items?: Array<Record<string, unknown>> } }>(
      `/agents?limit=${pageSize}&offset=${rawItems.length}&sort=%2Bid`
    );
    const page = response.data.data?.affected_items ?? [];
    total = response.data.data?.total_affected_items ?? rawItems.length + page.length;
    rawItems.push(...page);
    if (page.length === 0) break;
  } while (rawItems.length < total && rawItems.length < 10_000);

  const items = rawItems.map((item) => mapAgentItem(item));
  const countStatus = (status: AgentStatus) => items.filter((item) => item.status === status).length;

  return {
    status: 'connected',
    message: 'Wazuh agents loaded',
    updatedAt: new Date().toISOString(),
    total,
    active: countStatus('active'),
    disconnected: countStatus('disconnected'),
    neverConnected: countStatus('never_connected'),
    pending: countStatus('pending'),
    items
  };
}

type SyscollectorResponse = { data?: { affected_items?: Array<Record<string, unknown>> } };

function emptyDevice(agentId: string, status: AgentDevice['status'], message: string): AgentDevice {
  return {
    status,
    message,
    agentId,
    hostname: null,
    architecture: null,
    osName: null,
    kernel: null,
    cpu: null,
    cpuCores: null,
    ramTotalKb: null,
    boardSerial: null,
    agentPackage: null,
    interfaces: [],
    scanTime: null
  };
}

function nested(source: Record<string, unknown> | undefined, key: string) {
  const value = source?.[key];
  return value && typeof value === 'object' ? (value as Record<string, unknown>) : undefined;
}

function optionalNumber(source: Record<string, unknown> | undefined, key: string) {
  const value = Number(source?.[key]);
  return Number.isFinite(value) && value > 0 ? value : null;
}

export async function getAgentDevice(agentId: string): Promise<AgentDevice> {
  if (!isConfigured()) {
    return emptyDevice(agentId, 'demo', 'Demo / Not Connected');
  }

  const base = `/syscollector/${agentId}`;
  // Each inventory section is independent; a missing scan for one should not hide the others.
  const [osResult, hardwareResult, packagesResult, ifaceResult, addrResult] = await Promise.allSettled([
    requestManager<SyscollectorResponse>(`${base}/os`),
    requestManager<SyscollectorResponse>(`${base}/hardware`),
    requestManager<SyscollectorResponse>(`${base}/packages?search=wazuh&limit=20`),
    requestManager<SyscollectorResponse>(`${base}/netiface?limit=100`),
    requestManager<SyscollectorResponse>(`${base}/netaddr?limit=200`)
  ]);
  const items = (result: PromiseSettledResult<ManagerRequestResult<SyscollectorResponse>>) =>
    result.status === 'fulfilled' ? result.value.data.data?.affected_items ?? [] : [];

  const results = [osResult, hardwareResult, packagesResult, ifaceResult, addrResult];
  if (results.every((result) => result.status === 'rejected')) {
    throw new Error('Manager syscollector unavailable');
  }

  const device = emptyDevice(agentId, 'connected', 'Device inventory loaded');

  const os = items(osResult)[0];
  if (os) {
    const osInfo = nested(os, 'os');
    device.hostname = optionalString(os, ['hostname']) ?? null;
    device.architecture = optionalString(os, ['architecture']) ?? null;
    device.osName = [optionalString(osInfo ?? {}, ['name']), optionalString(osInfo ?? {}, ['version'])].filter(Boolean).join(' ') || null;
    device.kernel = [optionalString(os, ['sysname']), optionalString(os, ['release'])].filter(Boolean).join(' ') || null;
    device.scanTime = optionalString(nested(os, 'scan') ?? {}, ['time']) ?? null;
  }

  const hardware = items(hardwareResult)[0];
  if (hardware) {
    const cpu = nested(hardware, 'cpu');
    device.cpu = optionalString(cpu ?? {}, ['name']) ?? null;
    device.cpuCores = optionalNumber(cpu, 'cores');
    device.ramTotalKb = optionalNumber(nested(hardware, 'ram'), 'total');
    const serial = optionalString(hardware, ['board_serial']);
    device.boardSerial = serial && serial !== ' ' ? serial : null;
  }

  const agentPackage = items(packagesResult).find((item) => /wazuh[\s-]agent/i.test(String(item.name ?? '')));
  if (agentPackage) {
    device.agentPackage = {
      name: String(agentPackage.name),
      version: optionalString(agentPackage, ['version']) ?? null,
      installTime: optionalString(agentPackage, ['install_time']) ?? null
    };
  }

  const addressesByIface = new Map<string, string[]>();
  for (const address of items(addrResult)) {
    const iface = optionalString(address, ['iface']);
    const value = optionalString(address, ['address']);
    if (!iface || !value) continue;
    addressesByIface.set(iface, [...(addressesByIface.get(iface) ?? []), value]);
  }
  device.interfaces = items(ifaceResult)
    .map((iface): AgentNetworkInterface => {
      const name = optionalString(iface, ['name']) ?? 'unknown';
      const mac = optionalString(iface, ['mac']);
      return {
        name,
        mac: mac && mac !== '00:00:00:00:00:00' ? mac : undefined,
        state: optionalString(iface, ['state']),
        addresses: addressesByIface.get(name) ?? []
      };
    })
    .filter((iface) => iface.name !== 'lo' && !/loopback/i.test(iface.name));

  return device;
}

export type AgentDeployConfig = {
  status: 'connected' | 'demo' | 'error';
  message: string;
  managerVersion: string | null;
  serverAddress: string;
  groups: string[];
};

// Address agents should enroll against; defaults to the host of the manager API URL.
function getEnrollmentAddress() {
  const explicit = process.env.WAZUH_AGENT_ENROLL_ADDRESS?.trim();
  if (explicit) return explicit;
  const baseUrl = getManagerConfig().baseUrl;
  if (!baseUrl) return '';
  try {
    return new URL(baseUrl).hostname;
  } catch {
    return '';
  }
}

export async function getAgentDeployConfig(): Promise<AgentDeployConfig> {
  const serverAddress = getEnrollmentAddress();
  if (!isConfigured()) {
    return { status: 'demo', message: 'Demo / Not Connected', managerVersion: null, serverAddress, groups: ['default'] };
  }

  const [info, groups] = await Promise.all([
    requestManager<{ data?: { affected_items?: Array<{ version?: string }> } }>('/manager/info'),
    requestManager<{ data?: { affected_items?: Array<{ name?: string }> } }>('/groups?limit=500&select=name')
  ]);

  const version = info.data.data?.affected_items?.[0]?.version?.replace(/^v/i, '') ?? null;
  const groupNames = (groups.data.data?.affected_items ?? [])
    .map((group) => group.name)
    .filter((name): name is string => typeof name === 'string' && name.length > 0);

  return {
    status: 'connected',
    message: 'Wazuh Manager connected',
    managerVersion: version,
    serverAddress,
    groups: groupNames.length ? groupNames : ['default']
  };
}

export type RuleDefinition = {
  id: string;
  level: number;
  description: string;
  filename: string;
  /** `ruleset/rules` for stock Wazuh rules, `etc/rules` for local custom rules. */
  relativeDirname: string;
  custom: boolean;
  status: string;
  groups: string[];
  mitre: string[];
  compliance: Record<string, string[]>;
  details: Record<string, unknown>;
};

const ruleCache = new Map<string, { value: RuleDefinition | null; expires: number }>();

// Rule definitions from the manager's loaded ruleset. Cached for ten minutes; rules change rarely.
export async function getRuleDefinitions(ids: string[]): Promise<Record<string, RuleDefinition | null>> {
  const out: Record<string, RuleDefinition | null> = {};
  const wanted = [...new Set(ids.filter((id) => /^\d{1,10}$/.test(id)))];
  const missing = wanted.filter((id) => {
    const hit = ruleCache.get(id);
    if (hit && hit.expires > Date.now()) { out[id] = hit.value; return false; }
    return true;
  });
  if (!missing.length || !isConfigured()) return out;
  for (let index = 0; index < missing.length; index += 100) {
    const chunk = missing.slice(index, index + 100);
    const response = await requestManager<{ data?: { affected_items?: Array<Record<string, any>> } }>(`/rules?rule_ids=${chunk.join(',')}&limit=${chunk.length}`);
    const found = new Map((response.data.data?.affected_items ?? []).map((item) => [String(item.id), item]));
    for (const id of chunk) {
      const item = found.get(id);
      const value: RuleDefinition | null = item ? {
        id,
        level: Number(item.level ?? 0),
        description: String(item.description ?? ''),
        filename: String(item.filename ?? ''),
        relativeDirname: String(item.relative_dirname ?? ''),
        custom: String(item.relative_dirname ?? '').startsWith('etc/'),
        status: String(item.status ?? ''),
        groups: Array.isArray(item.groups) ? item.groups.map(String) : [],
        mitre: Array.isArray(item.mitre) ? item.mitre.map(String) : [],
        compliance: Object.fromEntries(['pci_dss', 'gdpr', 'hipaa', 'nist_800_53', 'tsc', 'gpg13'].map((key) => [key, Array.isArray(item[key]) ? item[key].map(String) : []]).filter(([, values]) => (values as string[]).length)),
        details: (item.details && typeof item.details === 'object') ? item.details : {}
      } : null;
      ruleCache.set(id, { value, expires: Date.now() + 10 * 60 * 1000 });
      out[id] = value;
    }
  }
  return out;
}

// For the Settings page: manager version and API reachability in one call.
export async function getManagerInfo(): Promise<{ version: string | null; name: string | null; type: string | null }> {
  if (!isConfigured()) return { version: null, name: null, type: null };
  const response = await requestManager<{ data?: { affected_items?: Array<{ version?: string; name?: string; type?: string }> } }>('/manager/info');
  const item = response.data.data?.affected_items?.[0];
  return { version: item?.version?.replace(/^v/i, '') ?? null, name: item?.name ?? null, type: item?.type ?? null };
}

// --- Manager health (used by the Wazuh Management page) -----------------------------------------

export function isManagerConfigured() {
  return isConfigured();
}

export type DaemonState = { name: string; status: string };

/** Daemon list from `/manager/status` (wazuh-analysisd, wazuh-remoted, wazuh-db …). */
export async function getManagerDaemons(): Promise<DaemonState[]> {
  if (!isConfigured()) return [];
  const response = await requestManager<{ data?: { affected_items?: Array<Record<string, unknown>> } }>('/manager/status');
  const item = response.data.data?.affected_items?.[0] ?? {};
  return Object.entries(item)
    .filter(([, value]) => typeof value === 'string')
    .map(([name, value]) => ({ name, status: String(value) }));
}

/**
 * When a daemon last started, from `/manager/daemons/stats`. This is the only thing that says a
 * restart has actually happened: `/rules` is served by reading the files, so a rule written a
 * second ago appears there whether or not analysisd has reloaded.
 *
 * `getDaemonCounters` cannot answer it — on a manager where the legacy `/manager/stats/<daemon>`
 * endpoint still works it returns those counters and never reaches the endpoint carrying `uptime`.
 */
export async function getDaemonStartedAt(daemon: 'analysisd' | 'remoted'): Promise<string | null> {
  if (!isConfigured()) return null;
  const response = await requestManager<{ data?: { affected_items?: Array<Record<string, unknown>> } }>(
    `/manager/daemons/stats?daemons_list=wazuh-${daemon}`
  ).catch(() => null);
  const uptime = response?.data.data?.affected_items?.[0]?.uptime;
  return typeof uptime === 'string' && !Number.isNaN(Date.parse(uptime)) ? uptime : null;
}

/**
 * Daemon counters, flattened to `path -> number`.
 *
 * Wazuh 4.4 replaced `/manager/stats/<daemon>` (flat keys) with `/manager/daemons/stats` (nested
 * under `metrics`). Both shapes are read and flattened, so the page works on either version and
 * shows every counter the manager reports instead of a fixed list.
 */
export async function getDaemonCounters(daemon: 'analysisd' | 'remoted'): Promise<{ source: string; counters: Record<string, number>; uptime: string | null } | null> {
  if (!isConfigured()) return null;

  const legacy = await requestManager<{ data?: { affected_items?: Array<Record<string, unknown>> } }>(`/manager/stats/${daemon}`).catch(() => null);
  const legacyItem = legacy?.data.data?.affected_items?.[0];
  if (legacyItem && Object.keys(legacyItem).length > 0) {
    return { source: `/manager/stats/${daemon}`, counters: flattenNumbers(legacyItem), uptime: null };
  }

  const modern = await requestManager<{ data?: { affected_items?: Array<Record<string, unknown>> } }>(
    `/manager/daemons/stats?daemons_list=wazuh-${daemon}`
  ).catch(() => null);
  const modernItem = modern?.data.data?.affected_items?.[0];
  if (modernItem) {
    const metrics = (modernItem.metrics && typeof modernItem.metrics === 'object' ? modernItem.metrics : modernItem) as Record<string, unknown>;
    return {
      source: '/manager/daemons/stats',
      counters: flattenNumbers(metrics),
      uptime: typeof modernItem.uptime === 'string' ? modernItem.uptime : null
    };
  }

  return null;
}

/** Every finite number in an object, keyed by dotted path. Arrays are indexed. */
function flattenNumbers(input: unknown, prefix = '', out: Record<string, number> = {}): Record<string, number> {
  if (input === null || typeof input !== 'object') {
    const value = Number(input);
    if (prefix && typeof input !== 'boolean' && Number.isFinite(value)) out[prefix] = value;
    return out;
  }
  for (const [key, value] of Object.entries(input as Record<string, unknown>)) {
    flattenNumbers(value, prefix ? `${prefix}.${key}` : key, out);
  }
  return out;
}

export type ManagerLogLine = { timestamp: string | null; tag: string; level: string; description: string };

/** Most recent manager log lines at `level` or worse — the "why is nothing being written" evidence. */
export async function getManagerLogs(level: 'error' | 'warning' | 'critical' = 'error', limit = 15): Promise<ManagerLogLine[]> {
  if (!isConfigured()) return [];
  const response = await requestManager<{ data?: { affected_items?: Array<Record<string, unknown>> } }>(
    `/manager/logs?level=${level}&limit=${Math.min(Math.max(limit, 1), 100)}&sort=-timestamp`
  );
  return (response.data.data?.affected_items ?? []).map((item) => ({
    timestamp: typeof item.timestamp === 'string' ? item.timestamp : null,
    tag: String(item.tag ?? 'wazuh'),
    level: String(item.level ?? level),
    description: String(item.description ?? '').slice(0, 400)
  }));
}

/** The caller asked for something that is not removable, rather than the manager refusing. */
export class AgentInputError extends Error {}

/**
 * Removes an agent from the manager. The agent keeps running on its machine but is de-registered:
 * it stops reporting, and its key has to be issued again before it can come back. `status=all` and
 * `older_than=0s` mean "this agent whatever state it is in", rather than the API's default, which
 * only deletes agents that have been quiet for a while.
 */
export async function removeAgent(id: string): Promise<{ message: string }> {
  if (!isConfigured()) throw new Error('Wazuh Manager not configured');
  if (!/^\d{1,8}$/.test(id)) throw new AgentInputError('That is not an agent id');
  // 000 is the manager's own entry; deleting it is not a thing the API will do, and asking is worse
  // than refusing here.
  if (Number(id) === 0) throw new AgentInputError('The Wazuh manager itself cannot be removed');

  const query = new URLSearchParams({ agents_list: id, status: 'all', older_than: '0s' });
  const response = await requestManager<{
    data?: { affected_items?: unknown[]; failed_items?: Array<{ error?: { message?: string } }>; total_failed_items?: number };
    message?: string;
  }>(`/agents?${query}`, { method: 'DELETE' });

  // The API answers 200 even when it refused, with the reason inside failed_items.
  const data = response.data?.data ?? {};
  if (!data.affected_items?.length) {
    throw new Error(data.failed_items?.[0]?.error?.message || response.data?.message || 'The manager did not remove the agent');
  }
  return { message: response.data?.message ?? 'Agent removed' };
}

/** Restarts wazuh-manager through the API, to bring a stopped daemon (analysisd, remoted) back. */
export async function restartManager(): Promise<string> {
  if (!isConfigured()) throw new Error('Wazuh Manager not configured');
  const response = await requestManager<{ data?: { affected_items?: string[] }; message?: string }>('/manager/restart', { method: 'PUT' });
  return response.data.message ?? 'Restart requested';
}
