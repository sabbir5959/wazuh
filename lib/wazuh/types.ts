export type TimeRange = '15m' | '1h' | '6h' | '24h' | '7d';
export type SeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low';

export type AlertFilters = {
  /** ISO bounds of the time window; see lib/wazuh/time-window.ts. */
  start?: string;
  end?: string;
  severity?: SeverityFilter;
  product?: string;
  sourceIp?: string;
  destinationIp?: string;
  ruleId?: string;
  agent?: string;
  hostname?: string;
  username?: string;
  protocol?: string;
  eventCategory?: string;
  hash?: string;
  domain?: string;
  process?: string;
  eventType?: string;
};

export type ApiMode = 'connected' | 'demo' | 'error';

export type AgentStatus = 'active' | 'disconnected' | 'never_connected' | 'pending' | 'unknown';

export type SeverityLabel = 'critical' | 'high' | 'medium' | 'low';

export type AlertRow = {
  time: string;
  severity: SeverityLabel;
  severityLevel?: number | null;
  ruleId: string;
  ruleDescription: string;
  ruleGroup?: string;
  fullLog: string;
  sourceIp: string;
  destinationIp: string;
  sourcePort?: string;
  destinationPort?: string;
  protocol?: string;
  sourceHost?: string;
  destinationHost?: string;
  sourceHostname?: string;
  destinationHostname?: string;
  userName?: string;
  hostName?: string;
  agentId?: string;
  agent: string;
  agentName?: string;
  product: string;
  vendor?: string;
  eventAction?: string;
  eventCategory?: string;
  eventType?: string;
  command?: string;
  processName?: string;
  filePath?: string;
  fileHash?: string;
  url?: string;
  domain?: string;
  ioc?: string;
  mitreTechnique: string;
  rawEvent?: Record<string, unknown>;
};

export type AlertTrendPoint = {
  time: string;
  count: number;
};

export type SeverityBucket = {
  label: SeverityLabel;
  value: number;
};

export type KpiSummary = {
  totalAlerts: number | null;
  critical: number | null;
  high: number | null;
  medium: number | null;
  low: number | null;
  activeAgents: number | null;
};

export type AgentRow = {
  id: string;
  name: string;
  ip: string;
  status: AgentStatus;
  version?: string;
  os?: string;
  lastKeepalive?: string | null;
  registerDate?: string | null;
  registerIp?: string;
  nodeName?: string;
  alertCount?: number | null;
  osName?: string;
  osPlatform?: string;
  osVersion?: string;
  groups?: string[];
};

export type AgentAlertCount = {
  agentId: string;
  count: number;
  critical: number;
  high: number;
  lastAlert: string | null;
};

export type AgentNetworkInterface = {
  name: string;
  mac?: string;
  state?: string;
  addresses: string[];
};

// Device inventory collected by the agent's syscollector module; null fields mean the scan has not reported them.
export type AgentDevice = {
  status: ApiMode;
  message: string;
  agentId: string;
  hostname: string | null;
  architecture: string | null;
  osName: string | null;
  kernel: string | null;
  cpu: string | null;
  cpuCores: number | null;
  ramTotalKb: number | null;
  boardSerial: string | null;
  agentPackage: { name: string; version: string | null; installTime: string | null } | null;
  interfaces: AgentNetworkInterface[];
  scanTime: string | null;
};

// Per-agent inventory the agent's syscollector module already collects but the Device panel does not
// show: what is installed, what is running, what is listening, and (Windows) which patches are on.
export const AGENT_INVENTORY_KINDS = ['packages', 'processes', 'ports', 'hotfixes'] as const;
export type AgentInventoryKind = (typeof AGENT_INVENTORY_KINDS)[number];

export type AgentPackageRow = {
  name: string;
  version: string | null;
  architecture: string | null;
  vendor: string | null;
  format: string | null;
  sizeBytes: number | null;
  installTime: string | null;
  location: string | null;
};

export type AgentProcessRow = {
  pid: string;
  ppid: string | null;
  name: string;
  user: string | null;
  state: string | null;
  cmd: string | null;
  startTime: string | null;
  residentKb: number | null;
  threads: number | null;
};

export type AgentPortRow = {
  protocol: string | null;
  localIp: string | null;
  localPort: number | null;
  remoteIp: string | null;
  remotePort: number | null;
  state: string | null;
  process: string | null;
  pid: string | null;
  // A listening socket bound to 0.0.0.0 / :: answers the whole network; bound to loopback it does not.
  reach: 'network' | 'local' | 'unknown';
  // Set when a listening port is a service worth questioning on a payment network.
  notable: string | null;
};

export type AgentHotfixRow = {
  hotfix: string;
  scanTime: string | null;
};

type AgentInventoryMeta = {
  status: ApiMode;
  message: string;
  agentId: string;
  // Rows the agent reports in total for this section, before paging; null when the Manager omits it.
  total: number | null;
  offset: number;
  limit: number;
  search: string;
  scanTime: string | null;
};

export type AgentInventoryPage =
  | (AgentInventoryMeta & { kind: 'packages'; rows: AgentPackageRow[] })
  | (AgentInventoryMeta & { kind: 'processes'; rows: AgentProcessRow[] })
  | (AgentInventoryMeta & { kind: 'ports'; rows: AgentPortRow[] })
  | (AgentInventoryMeta & { kind: 'hotfixes'; rows: AgentHotfixRow[] });

export type AgentSummary = {
  status: ApiMode;
  message: string;
  updatedAt: string;
  total: number | null;
  active: number | null;
  disconnected: number | null;
  neverConnected: number | null;
  pending: number | null;
  items: AgentRow[];
};

export type TopDestinationIpRow = {
  rank: number;
  destinationIp: string;
  alertCount: number;
  highestSeverity: SeverityLabel;
  firstSeen?: string | null;
  lastSeen?: string | null;
  sourceCount?: number;
  ruleCount?: number;
};

export type TopAgentRow = {
  rank: number;
  agent: string;
  alertCount: number;
  highestSeverity: SeverityLabel;
  firstSeen?: string | null;
  lastSeen?: string | null;
  ruleCount?: number;
};

export type TopUserRow = {
  rank: number;
  userName: string;
  alertCount: number;
  highestSeverity: SeverityLabel;
  firstSeen?: string | null;
  lastSeen?: string | null;
  agentCount?: number;
  ruleCount?: number;
};

export type TopSourceIpRow = {
  rank: number;
  sourceIp: string;
  alertCount: number;
  highestSeverity: SeverityLabel;
  firstSeen?: string | null;
  lastSeen?: string | null;
  ruleCount?: number;
  destinationIpCount?: number;
};

export type TopRuleRow = {
  ruleId: string;
  ruleDescription: string;
  count: number;
  highestLevel: number | null;
  firstSeen?: string | null;
  lastSeen?: string | null;
};

export type ClusterNode = {
  name: string;
  ip: string;
  status: string;
  role: string;
};

export type HealthResponse = {
  status: ApiMode;
  message: string;
  updatedAt: string;
  manager: {
    status: ApiMode;
    message: string;
  };
  indexer: {
    status: ApiMode;
    message: string;
  };
};
