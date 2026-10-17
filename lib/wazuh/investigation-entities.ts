// Entity types an analyst can investigate; each one matches any of its fields.
// Shared by the API (indexer query) and the page (Lucene pivot links), so no server imports here.

// Network fields differ per decoder: Palo Alto uses source_address, Cisco FTD src_ip, stock Wazuh srcip.
export const SOURCE_IP_FIELDS = ['data.srcip', 'data.source_address', 'data.src_ip'];
export const DESTINATION_IP_FIELDS = ['data.dstip', 'data.destination_address', 'data.dst_ip'];
export const USER_FIELDS = ['data.srcuser', 'data.dstuser', 'data.source_user', 'data.username', 'data.win.eventdata.targetUserName', 'data.win.eventdata.subjectUserName'];

export const ENTITY_TYPES = {
  ip: { label: 'IP address', placeholder: 'e.g. 10.0.0.15', fields: [...SOURCE_IP_FIELDS, ...DESTINATION_IP_FIELDS, 'agent.ip'] },
  agent: { label: 'Agent', placeholder: 'e.g. pso-siem-dc', fields: ['agent.name', 'agent.id'] },
  user: { label: 'User', placeholder: 'e.g. administrator', fields: USER_FIELDS },
  rule: { label: 'Rule ID', placeholder: 'e.g. 5710', fields: ['rule.id'] },
  hash: { label: 'File hash', placeholder: 'MD5 / SHA1 / SHA256', fields: ['syscheck.md5_after', 'syscheck.sha1_after', 'syscheck.sha256_after', 'data.virustotal.source.sha1'] }
} as const;

export type EntityType = keyof typeof ENTITY_TYPES;
export type Entity = { type: EntityType; value: string };

const IPV4 = /^(\d{1,3}\.){3}\d{1,3}$/;
const IPV6 = /^[0-9a-f:]+$/i;

export function parseEntity(type: string | null, value: string | null): Entity | null {
  const trimmed = (value ?? '').trim();
  if (!type || !(type in ENTITY_TYPES) || !trimmed || trimmed.length > 256) return null;
  // IP-typed index fields reject non-IP terms, which would fail the whole search.
  if (type === 'ip' && !IPV4.test(trimmed) && !(trimmed.includes(':') && IPV6.test(trimmed))) return null;
  return { type: type as EntityType, value: trimmed };
}

export function entityLucene(entity: Entity) {
  const phrase = `"${entity.value.replace(/[\\"]/g, '\\$&')}"`;
  return `(${ENTITY_TYPES[entity.type].fields.map((field) => `${field}:${phrase}`).join(' OR ')})`;
}
