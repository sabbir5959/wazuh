import type { AlertRow, SeverityLabel } from './types';
import { severityLabelFromLevel } from './severity';

function toStringValue(value: unknown): string {
  if (Array.isArray(value)) {
    return toStringValue(value[0]);
  }

  if (value == null) {
    return '';
  }

  if (typeof value === 'string') {
    return value;
  }

  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }

  return '';
}

function pickFirst(source: Record<string, unknown>, paths: string[]): string {
  for (const path of paths) {
    const parts = path.split('.');
    let current: unknown = source;

    for (const part of parts) {
      if (current == null || typeof current !== 'object') {
        current = undefined;
        break;
      }

      current = (current as Record<string, unknown>)[part];
    }

    const value = toStringValue(current);
    if (value) {
      return value;
    }
  }

  return 'N/A';
}

function toNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value;
  }

  if (typeof value === 'string') {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : null;
  }

  return null;
}

export function mapAlertDocument(document: Record<string, unknown>): AlertRow {
  const rule = (document.rule as Record<string, unknown> | undefined) ?? {};
  const data = (document.data as Record<string, unknown> | undefined) ?? {};
  const agent = (document.agent as Record<string, unknown> | undefined) ?? {};
  const source = (data.source as Record<string, unknown> | undefined) ?? {};
  const destination = (data.destination as Record<string, unknown> | undefined) ?? {};
  const event = (document.event as Record<string, unknown> | undefined) ?? {};
  const host = (document.host as Record<string, unknown> | undefined) ?? {};
  const user = (document.user as Record<string, unknown> | undefined) ?? {};
  const process = (data.process as Record<string, unknown> | undefined) ?? (document.process as Record<string, unknown> | undefined) ?? {};
  const file = (data.file as Record<string, unknown> | undefined) ?? (document.file as Record<string, unknown> | undefined) ?? {};
  const network = (data.network as Record<string, unknown> | undefined) ?? (document.network as Record<string, unknown> | undefined) ?? {};
  const mitre = (data.mitre as Record<string, unknown> | undefined) ?? {};

  const level = toNumber(rule.level ?? document.level);
  const severity = severityLabelFromLevel(level);
  const ruleDescription = toStringValue(rule.description ?? data.description ?? document.description);
  const ruleId = pickFirst(document, [
    'rule.id',
    'data.rule.id',
    'rule_id',
    'data.rule_id',
    'rule.id.keyword',
    'data.rule.id.keyword',
    'id',
    'data.id'
  ]);
  const fullLog = pickFirst(document, ['full_log', 'data.full_log', 'data.message', 'message', 'data.log', 'log', 'data.description', 'description']);
  const sourceIp = pickFirst(document, [
    'data.source_address',
    'source_address',
    'data.srcip',
    'data.src_ip',
    'data.srcaddr',
    'data.src_addr',
    'srcip',
    'src_ip',
    'srcaddr',
    'src_addr',
    'source.ip',
    'data.source.ip'
  ]);
  const destinationIp = pickFirst(document, [
    'data.destination_address',
    'destination_address',
    'data.dstip',
    'data.dst_ip',
    'data.dstaddr',
    'data.dst_addr',
    'dstip',
    'dst_ip',
    'dstaddr',
    'dst_addr',
    'destination.ip',
    'data.destination.ip'
  ]);
  const sourceHostname = pickFirst(document, [
    'data.source.hostname',
    'data.source_host',
    'data.src_host',
    'data.src_hostname',
    'source.hostname',
    'source_host',
    'src_host',
    'src_hostname',
    'source.name',
    'data.source.name'
  ]);
  const destinationHostname = pickFirst(document, [
    'data.destination.hostname',
    'data.destination_host',
    'data.dst_host',
    'data.dst_hostname',
    'destination.hostname',
    'destination_host',
    'dst_host',
    'dst_hostname',
    'destination.name',
    'data.destination.name'
  ]);
  const sourcePort = pickFirst(document, [
    'data.source_port',
    'source_port',
    'data.src_port',
    'src_port',
    'data.source.port',
    'source.port',
    'data.srcport',
    'srcport'
  ]);
  const destinationPort = pickFirst(document, [
    'data.destination_port',
    'destination_port',
    'data.dst_port',
    'dst_port',
    'data.destination.port',
    'destination.port',
    'data.dstport',
    'dstport'
  ]);
  const protocol = pickFirst(document, [
    'data.protocol',
    'protocol',
    'data.proto',
    'proto',
    'data.ip_proto',
    'ip_proto',
    'data.transport_protocol',
    'transport_protocol',
    'network.transport',
    'network.protocol'
  ]);
  const hostName = pickFirst(document, ['host.name', 'hostname', 'data.hostname', 'agent.hostname']);
  const agentId = pickFirst(document, ['agent.id']);
  const agentName = pickFirst(document, ['agent.name', 'agent.hostname', 'agent.id']);
  const userName = pickFirst(document, ['user.name', 'data.user.name', 'data.srcuser', 'data.dstuser', 'srcuser', 'dstuser', 'username']);
  const eventAction = pickFirst(document, ['event.action', 'data.action', 'action']);
  const eventCategory = pickFirst(document, ['event.category', 'data.category', 'category']);
  const eventType = pickFirst(document, ['event.type', 'data.type', 'type']);
  const command = pickFirst(document, ['process.command_line', 'process.command', 'data.command', 'command']);
  const processName = pickFirst(document, ['process.name', 'data.process.name', 'data.process_name', 'process']);
  const filePath = pickFirst(document, ['file.path', 'data.file.path', 'data.path', 'path']);
  const fileHash = pickFirst(document, ['file.hash.sha256', 'file.hash.md5', 'file.hash.sha1', 'hash', 'data.hash', 'data.file.hash.sha256']);
  const url = pickFirst(document, ['url.full', 'url.original', 'data.url', 'http.url', 'data.http.url']);
  const domain = pickFirst(document, ['destination.domain', 'source.domain', 'domain', 'data.domain', 'http.request.domain', 'dns.question.name']);
  const ioc = pickFirst(document, ['rule.mitre.id', 'data.ioc', 'ioc', 'threat.indicator']);
  const ruleGroup = pickFirst(document, ['rule.groups', 'data.rule.groups']);
  const vendor = pickFirst(document, ['data.vendor', 'vendor', 'data.product.vendor', 'product.vendor']);

  return {
    time: toStringValue(document.timestamp ?? document['@timestamp']) || 'N/A',
    severity,
    severityLevel: level,
    ruleId,
    // The rule's own name, never the raw line. A table column holding four thousand characters of
    // firewall log is unreadable, and the log has a place of its own in the detail panel.
    ruleDescription: ruleDescription || 'N/A',
    fullLog: fullLog === 'N/A' ? ruleDescription || 'No log available' : fullLog,
    sourceIp,
    destinationIp,
    sourcePort: sourcePort === 'N/A' ? undefined : sourcePort,
    destinationPort: destinationPort === 'N/A' ? undefined : destinationPort,
    protocol: protocol === 'N/A' ? undefined : protocol,
    sourceHost: sourceHostname === 'N/A' ? undefined : sourceHostname,
    destinationHost: destinationHostname === 'N/A' ? undefined : destinationHostname,
    sourceHostname: sourceHostname === 'N/A' ? undefined : sourceHostname,
    destinationHostname: destinationHostname === 'N/A' ? undefined : destinationHostname,
    userName: userName === 'N/A' ? undefined : userName,
    hostName: hostName === 'N/A' ? undefined : hostName,
    agentId: agentId === 'N/A' ? undefined : agentId,
    agent: agentName,
    agentName: agentName === 'N/A' ? undefined : agentName,
    product: pickFirst(document, ['data.product.name', 'data.vendor', 'rule.groups', 'decoder.name', 'data.product', 'product.name']),
    vendor: vendor === 'N/A' ? undefined : vendor,
    eventAction: eventAction === 'N/A' ? undefined : eventAction,
    eventCategory: eventCategory === 'N/A' ? undefined : eventCategory,
    eventType: eventType === 'N/A' ? undefined : eventType,
    command: command === 'N/A' ? undefined : command,
    processName: processName === 'N/A' ? undefined : processName,
    filePath: filePath === 'N/A' ? undefined : filePath,
    fileHash: fileHash === 'N/A' ? undefined : fileHash,
    url: url === 'N/A' ? undefined : url,
    domain: domain === 'N/A' ? undefined : domain,
    ioc: ioc === 'N/A' ? undefined : ioc,
    ruleGroup: ruleGroup === 'N/A' ? undefined : ruleGroup,
    mitreTechnique: pickFirst(document, ['data.mitre.technique', 'data.mitre.id', 'mitre.technique', 'mitre.id']),
    rawEvent: document
  };
}

export function severityFromBucketName(bucketName: string): SeverityLabel {
  const normalized = bucketName.toLowerCase();
  if (normalized.includes('critical')) {
    return 'critical';
  }
  if (normalized.includes('high')) {
    return 'high';
  }
  if (normalized.includes('medium')) {
    return 'medium';
  }
  return 'low';
}

export function getTextFieldValue(source: Record<string, unknown>, path: string): string {
  return pickFirst(source, [path]);
}
