// Reading an appliance log line that no decoder understood.
//
// A WAF or firewall writes one long line and Wazuh stores it whole in `full_log`. When its decoder
// does not match the product's logging template — which is normal, templates are configurable —
// the alert arrives with a rule name and nothing else. The analyst is then looking at four
// thousand characters of quoted CSV trying to find the one thing that matters: who, what, and
// whether it was blocked.
//
// This pulls that out by pattern rather than by field position. Position depends on the logging
// profile and changes between devices; an embedded HTTP request or a "HTTP/1.1 404" does not.
// Nothing is guessed: a value is only reported when its shape is unambiguous, so a quiet readout
// means "could not tell", never "nothing happened".

export type Readout = { label: string; value: string; tone?: 'alarm' | 'calm' };

const IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
const PRIVATE = /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;
/** Placeholders a device writes when it has no address to put: never worth showing as an actor. */
const NOT_AN_ADDRESS = new Set(['0.0.0.0', '255.255.255.255']);

const clip = (text: string, max = 400) => (text.length > max ? `${text.slice(0, max)}…` : text);
/** Logs arrive with CRLF written out as literal backslash-r; both forms mean a line break. */
const unwrap = (text: string) => text.replace(/\\r\\n|\\n|\\r/g, '\n');

function header(block: string, name: string) {
  const found = new RegExp(`(?:^|\\n)${name}:[ \\t]*([^\\n"]+)`, 'i').exec(block);
  return found?.[1].trim() || null;
}

/**
 * Percent-encoded payloads are the normal way an injection attempt reaches a log, and reading one
 * as-is is how a `;id` goes unnoticed. Decoded only for display, never for matching.
 */
function decodeUrl(text: string) {
  try {
    const decoded = decodeURIComponent(text.replace(/\+/g, ' '));
    return decoded !== text ? decoded : null;
  } catch {
    return null;
  }
}

export function readLog(fullLog: string | null | undefined): Readout[] {
  if (!fullLog || fullLog.length < 20) return [];
  const log = unwrap(fullLog);
  const out: Readout[] = [];

  // The request line, plus the headers that follow it in the same quoted block.
  const request = /\b(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT) (\/\S*) (HTTP\/\d(?:\.\d)?)/.exec(log);
  if (request) {
    const [, method, target] = request;
    out.push({ label: 'Request', value: clip(`${method} ${target}`) });
    const decoded = decodeUrl(target);
    // Worth its own line: this is the part that says what the request was trying to do.
    if (decoded) out.push({ label: 'Request, decoded', value: clip(decoded), tone: 'alarm' });

    const after = log.slice(request.index);
    const host = header(after, 'Host');
    const agent = header(after, 'User-Agent');
    if (host) out.push({ label: 'Host asked for', value: clip(host, 120) });
    if (agent) out.push({ label: 'Client', value: clip(agent, 120) });
  }

  // The response the server sent back, when the log carries it.
  const response = /HTTP\/\d(?:\.\d)? (\d{3})(?:[ \t]+([A-Za-z][A-Za-z ]{0,30}))?/g;
  for (let hit = response.exec(log); hit; hit = response.exec(log)) {
    // The request line's own "HTTP/1.1" is followed by nothing numeric; only a status matches here.
    if (request && hit.index === request.index + request[0].length - request[3].length) continue;
    out.push({ label: 'Answered with', value: `${hit[1]}${hit[2] ? ` ${hit[2].trim()}` : ''}` });
    break;
  }

  // What the device did about it. These words are written by the product, not inferred.
  const verdict = /"(blocked|alerted|passed|dropped|denied|allowed|rejected)"/i.exec(log);
  if (verdict) {
    const word = verdict[1].toLowerCase();
    const stopped = word === 'blocked' || word === 'dropped' || word === 'denied' || word === 'rejected';
    out.push({
      label: 'The device',
      value: stopped ? `${word} it` : `only ${word} — the request was not stopped`,
      tone: stopped ? 'calm' : 'alarm'
    });
  }

  // Named violations and signatures, which say what the product thought it was.
  const violations = [...new Set([...log.matchAll(/\bVIOL_[A-Z_]+/g)].map((hit) => hit[0]))];
  if (violations.length) out.push({ label: 'Violation', value: violations.join(', ') });
  // Signature names sit inside a quoted CSV field and quote their own terms by doubling them
  // ("" for "), which is what stops a plain quoted-string match from ever reaching them.
  const flat = log.replace(/""/g, "'");
  const signatures = [...new Set(
    [...flat.matchAll(/([^",]{0,60}(?:execution attempt|command execution|injection|traversal|cross.site|directory indexing|overflow|exploit|scanner|brute.force)[^",]{0,40})/gi)]
      .map((hit) => hit[1].replace(/\s+/g, ' ').trim())
      .filter((name) => name.length > 6)
  )];
  if (signatures.length) out.push({ label: 'Matched', value: clip(signatures.slice(0, 3).join(' · '), 240) });

  // Addresses, only once something else was understood. On their own they add nothing: the detail
  // panel already lists source and destination, and repeating them under a heading that promises
  // a reading of the log makes an empty reading look like a full one.
  if (!out.length) return out;
  const ips = [...new Set(log.match(IPV4) ?? [])].filter((ip) => !NOT_AN_ADDRESS.has(ip));
  const public_ = ips.filter((ip) => !PRIVATE.test(ip));
  if (public_.length) out.push({ label: public_.length === 1 ? 'Public address involved' : 'Public addresses involved', value: public_.slice(0, 6).join(', ') });
  const internal = ips.filter((ip) => PRIVATE.test(ip));
  if (internal.length) out.push({ label: 'Internal addresses', value: internal.slice(0, 6).join(', ') });

  return out;
}

// ---------------------------------------------------------------------------
// The same alert, written out as sentences.
//
// A row of fields answers "what is in this alert". It does not answer "what happened", which is
// the question someone opening it actually has, and which costs an analyst a minute of reading
// field names to assemble. This writes that minute out: who reached what, what the device called
// it, what the device did about it, and which box reported it.
//
// It only ever states what the alert carries. Nothing is inferred, nothing is filled in with a
// plausible default, and a field that is missing is left out of the sentence rather than guessed
// at — a summary that reads as certain about something the log never said is worse than no
// summary.

type Dict = Record<string, any>;

/** Decoder names are product ids; these are what the products are called out loud. */
const PRODUCTS: Array<[RegExp, string]> = [
  [/^f5[-_]?big|bigip|asm/i, 'F5 BIG-IP'],
  [/palo|panos/i, 'Palo Alto'],
  [/fortigate|fortinet/i, 'FortiGate'],
  [/checkpoint/i, 'Check Point'],
  [/cisco[-_]?asa|^asa$/i, 'Cisco ASA'],
  [/sophos/i, 'Sophos'],
  [/sonicwall/i, 'SonicWall'],
  [/mikrotik/i, 'MikroTik'],
  [/windows|eventchannel/i, 'Windows'],
  [/sshd/i, 'SSH'],
  [/apache|nginx|web[-_]?access/i, 'the web server'],
  [/suricata|snort/i, 'the IDS'],
  [/clamav|virustotal|yara/i, 'the malware scanner']
];

function productName(decoder: string | null): string | null {
  if (!decoder) return null;
  for (const [pattern, name] of PRODUCTS) if (pattern.test(decoder)) return name;
  return decoder;
}

const text = (value: unknown): string | null => {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed && trimmed !== '-' && trimmed !== 'unknown' ? trimmed : null;
};

const pick = (source: Dict, ...paths: string[]): string | null => {
  for (const path of paths) {
    const value = path.split('.').reduce<any>((node, key) => (node == null ? node : node[key]), source);
    const found = text(Array.isArray(value) ? value[0] : value);
    if (found) return found;
  }
  return null;
};

/** Words a device writes when it stopped the traffic, as opposed to only writing it down. */
const STOPPED = /^(deny|denied|drop|dropped|block|blocked|reset|reject|rejected|sinkhole|quarantine)/i;

function when(timestamp: string | null): string | null {
  if (!timestamp) return null;
  const at = new Date(timestamp);
  if (Number.isNaN(at.getTime())) return null;
  return at.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/**
 * A plain-English account of one Wazuh alert, or null when the alert carries too little to say
 * anything true about it.
 */
export function summarizeAlert(event: unknown): string | null {
  if (!event || typeof event !== 'object') return null;
  const source = event as Dict;
  const data = (source.data && typeof source.data === 'object' ? source.data : {}) as Dict;

  const src = pick(data, 'source_address', 'srcip', 'src_ip');
  const dst = pick(data, 'destination_address', 'dstip', 'dst_ip');
  const port = pick(data, 'destination_port', 'dstport', 'dst_port');
  const country = pick(data, 'source_location');
  const named = pick(data, 'threat_id', 'attack_type', 'threat_category');
  const rule = pick(source, 'rule.description');
  const action = pick(data, 'action');
  const level = pick(source, 'rule.level');
  const ruleId = pick(source, 'rule.id');
  const product = productName(pick(source, 'decoder.name', 'decoder.parent'));
  const device = pick(data, 'device_name', 'devname', 'hostname');
  const agent = pick(source, 'agent.name');
  const agentIp = pick(source, 'agent.ip');
  const at = when(pick(source, 'timestamp'));

  const sentences: string[] = [];

  // 1. Who reached what, and when.
  const actor = src ? `${src}${country && !/^\d+\.\d+\.\d+\.\d+/.test(country) ? ` (${country})` : ''}` : null;
  const target = dst ? `${dst}${port ? ` on port ${port}` : ''}` : null;
  if (actor && target) sentences.push(`${at ? `${at}: ` : ''}${actor} reached ${target}.`);
  else if (actor) sentences.push(`${at ? `${at}: ` : ''}Traffic from ${actor}; the log names no destination.`);
  else if (target) sentences.push(`${at ? `${at}: ` : ''}Something reached ${target}; the log names no source.`);
  else if (at) sentences.push(`Logged at ${at}.`);

  // 2. What it was called, and what was done about it. The device's own word for the action is
  // quoted rather than conjugated into the sentence: "drop", "alerted" and "reset-both" are
  // product vocabulary, and bending them into English is how a summary starts saying things the
  // log did not.
  const called = named || rule;
  if (called && action) {
    sentences.push(
      STOPPED.test(action)
        ? `Recorded as "${called}", and the device's action was "${action}" — it was stopped, so it did not reach the destination.`
        : `Recorded as "${called}", and the device's action was "${action}" — it was written down, not stopped, so it reached the destination.`
    );
  } else if (called) {
    sentences.push(`Recorded as "${called}". The alert carries no action, so it does not say whether anything was stopped.`);
  } else if (action) {
    sentences.push(`The device's action was "${action}". The alert names nothing more specific than the rule that matched.`);
  }

  // 3. Which box reported it, and under which rule — the part that says where to go looking.
  const reporters: string[] = [];
  if (product && device) reporters.push(`${product} "${device}"`);
  else if (product) reporters.push(product);
  else if (device) reporters.push(`device "${device}"`);
  if (agent) reporters.push(`Wazuh agent "${agent}"${agentIp ? ` (${agentIp})` : ''}`);
  const matched = ruleId ? `Wazuh rule ${ruleId}${level ? ` at level ${level}` : ''}` : null;
  if (reporters.length) {
    sentences.push(`Reported by ${reporters.join(', forwarded by ')}${matched ? `, matching ${matched}` : ''}.`);
  } else if (matched) {
    sentences.push(`Matched ${matched}. The alert names no device or agent.`);
  }

  // 4. Anything the raw line gives that the decoded fields did not — usually the request itself.
  const readout = readLog(pick(source, 'full_log', 'data.full_log', 'message'));
  const request = readout.find((row) => row.label === 'Request');
  const decoded = readout.find((row) => row.label === 'Request, decoded');
  // The method and path as written, then the decoded form when it differs — a percent-encoded
  // `..%2f..%2f` is exactly the part that must not stay unreadable in a summary.
  if (request) sentences.push(`The request was ${request.value}${decoded ? `, which decodes to ${decoded.value}` : ''}.`);
  else if (decoded) sentences.push(`The request decodes to ${decoded.value}.`);
  const answered = readout.find((row) => row.label === 'Answered with');
  if (answered) sentences.push(`The server answered ${answered.value}.`);

  return sentences.length >= 2 ? sentences.join(' ') : null;
}
