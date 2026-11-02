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
