// What kind of attack was this? Nothing in a Wazuh alert answers that directly, so this file
// settles on one answer per alert from whichever of four signals it carries.
//
// Why not rule.mitre.technique, the obvious candidate: on this deployment 1,387,819 alerts in a
// week come from Palo Alto rule 64508 ("Session dropped"), a reputation/policy deny that the stock
// ruleset tags "Exploit Public-Facing Application" and "Software Deployment Tools". Trusting MITRE
// would report 1.4M exploitation attempts a week and bury the ~900 real IPS detections underneath
// them. A deny of traffic from a known-bad address is not a typed attack, and no signal here
// treats it as one: 64508 carries no attack group, no signature and no threat category, so it
// simply never matches. It is reported separately, as volume, under its own heading.
//
// The four signals, strongest first:
//   1. data.attack_type       F5 ASM names the violation class itself ("SQL-Injection").
//   2. data.threat_id         Palo Alto's IPS signature name ("HTTP Directory Traversal Request
//                             Attempt"). Precise, and the only signal on the generic THREAT rules
//                             64502-64504, which carry no attack group at all.
//   3. rule.groups           Wazuh's own tags: rce, sql_injection, authentication_failed.
//   4. data.threat_category  Palo Alto's coarse classification (code-execution, info-leak). Last
//                             because it is blunt, but it is set on every THREAT alert, so it is
//                             what keeps coverage at 100%.
// rule.description is read too, so a custom rule gets typed from its wording alone, with no tags.

/** Canonical attack classes, in the order they are matched. Earlier wins. */
export type AttackTypeId =
  | 'recon'
  | 'c2'
  | 'malware'
  | 'brute_force'
  | 'sqli'
  | 'xss'
  | 'traversal'
  | 'command_injection'
  | 'rce'
  | 'auth_bypass'
  | 'ssrf'
  | 'dos'
  | 'mitm'
  | 'memory'
  | 'upload'
  | 'info_disclosure'
  | 'privilege_escalation'
  | 'web_other';

export type AttackType = {
  id: AttackTypeId;
  label: string;
  /** One or two words, for a chart axis or legend where the full label will not fit. */
  short: string;
  /** What the attacker is trying to achieve, in the words an analyst would use in a handover. */
  blurb: string;
  /** Matched against the raw text, before normalisation. For forms punctuation would destroy. */
  raw?: RegExp[];
  /** Whole-word needles matched against the normalised text. */
  needles: string[];
  /** rule.groups values that mean this class on their own. */
  groups: string[];
  /** data.threat_category values (Palo Alto's own classification). */
  categories: string[];
  /** True when the class means "we could not name it". Charts render it neutral, never a hue. */
  unnamed?: boolean;
  /**
   * How much it matters that one of these was NOT stopped, 1 worst. This is deliberately not the
   * declaration order, which is matching precedence: scanning is declared first so that a scanner
   * signature quoting an exploit is read as scanning, but an unblocked scan is the least of your
   * problems. Nor is it the Wazuh rule level, which on this deployment rates an obsolete-TLS
   * detection 14 and command-and-control traffic 5.
   */
  risk: number;
};

// Order is priority. Reconnaissance leads because scanner signatures quote the thing they scan
// for -- "HTTP Command Injection Vulnerability Scanner Detection" is a scanner, not an injection.
export const ATTACK_TYPES: AttackType[] = [
  {
    id: 'recon',
    risk: 18,
    short: 'Scanning',
    label: 'Scanning & reconnaissance',
    blurb: 'Mapping what you expose before picking a target. Noisy, and usually the first thing you see from an address that later tries something real.',
    needles: [
      'scanner', 'scanning', 'port scan', 'portscan', 'zgrab', 'masscan', 'nmap', 'qualys', 'nessus', 'nikto',
      'sipvicious', 'metasploit', 'zmap', 'shodan', 'censys', 'portmapper', 'rpcinfo', 'enumeration',
      'predictable resource location', 'forceful browsing', 'crawler', 'probe', 'fingerprint', 'reconnaissance'
    ],
    groups: ['recon', 'reconnaissance', 'scanner', 'web_scan', 'portscan', 'nmap'],
    categories: ['scan', 'hacktool']
  },
  {
    id: 'c2',
    risk: 1,
    short: 'C2 traffic',
    label: 'Command & control',
    blurb: 'A host here is talking to an attacker-controlled server. This means something is already inside, so it outranks every attempt on this page.',
    raw: [/^generic:/i, /^tunneling:/i, /\bc2\b/i],
    needles: [
      'command and control', 'command control', 'beacon', 'rat', 'remote access trojan', 'botnet',
      'tunneling', 'dns tunnel', 'covert channel', 'njrat', 'gh0st', 'zeroaccess', 'netwire', 'cobalt strike'
    ],
    groups: ['c2', 'command_and_control', 'botnet', 'backdoor'],
    categories: ['dns-c2', 'botnet', 'command-and-control', 'backdoor']
  },
  {
    id: 'malware',
    risk: 2,
    short: 'Malware',
    label: 'Malware & spyware',
    blurb: 'Malicious code delivered or detected. Pair it with the file integrity and malware pages before deciding how far it got.',
    needles: [
      'malware', 'trojan', 'spyware', 'ransomware', 'virus', 'worm', 'rootkit', 'keylogger', 'cryptominer',
      'coin miner', 'suspicious file downloading', 'malicious file', 'adware'
    ],
    groups: ['malware', 'virus', 'rootcheck_trojans', 'spyware'],
    categories: ['spyware', 'dns-malware', 'virus', 'wildfire-virus', 'grayware', 'phishing']
  },
  {
    id: 'brute_force',
    risk: 15,
    short: 'Brute force',
    label: 'Brute force & credential attacks',
    blurb: 'Guessing a way in one password at a time. Check whether any attempt succeeded, not just how many failed.',
    needles: ['brute force', 'bruteforce', 'password guessing', 'credential stuffing', 'password spray', 'dictionary attack', 'login attempts'],
    groups: ['authentication_failed', 'authentication_failures', 'brute_force', 'invalid_login', 'win_authentication_failed', 'authentication_denied'],
    categories: ['brute-force', 'insecure-credentials']
  },
  {
    id: 'sqli',
    risk: 7,
    short: 'SQL injection',
    label: 'SQL injection',
    blurb: 'Smuggling SQL through an input to read or change the database directly.',
    needles: ['sql injection', 'sqli', 'sql inject', 'blind sql'],
    groups: ['sql_injection', 'sqlinjection'],
    categories: ['sql-injection']
  },
  {
    id: 'xss',
    risk: 11,
    short: 'XSS',
    label: 'Cross-site scripting',
    blurb: 'Planting script in a page so it runs in someone else\u2019s browser, against their session.',
    needles: ['cross site scripting', 'xss', 'script injection'],
    groups: ['xss', 'cross_site_scripting'],
    categories: ['cross-site-scripting']
  },
  {
    id: 'traversal',
    risk: 6,
    short: 'Path traversal',
    label: 'Path traversal & file inclusion',
    blurb: 'Reaching outside the web root to read files that were never meant to be served \u2014 keys, configs, credentials.',
    needles: [
      'directory traversal', 'path traversal', 'file inclusion', 'local file inclusion', 'remote file include',
      'lfi', 'rfi', 'arbitrary file read', 'file disclosure', 'arbitrary file disclosure', 'etc passwd',
      'bash history', 'git', 'web config', 'file read vulnerability'
    ],
    groups: ['directory_traversal', 'path_traversal', 'lfi', 'rfi', 'file_inclusion'],
    categories: ['directory-traversal', 'path-traversal']
  },
  {
    id: 'command_injection',
    risk: 4,
    short: 'Command injection',
    label: 'Command injection',
    blurb: 'Getting the operating system to run an attacker\u2019s command. On an appliance this is usually a full takeover in one request.',
    needles: ['command injection', 'command execution', 'os command', 'shell command', 'command inject', 'shellshock'],
    groups: ['command_injection', 'shellshock'],
    categories: []
  },
  {
    id: 'rce',
    risk: 3,
    short: 'RCE',
    label: 'Remote code execution',
    blurb: 'Running attacker code on the target. The highest-value outcome there is, and worth treating as a breach attempt until proven blocked.',
    needles: ['remote code execution', 'code execution', 'arbitrary code', 'code injection', 'deserialization', 'insecure deserialization', 'template injection'],
    groups: ['rce', 'code_execution', 'exploit_attempt'],
    categories: ['code-execution']
  },
  {
    id: 'auth_bypass',
    risk: 8,
    short: 'Auth bypass',
    label: 'Authentication & access-control bypass',
    blurb: 'Skipping the login rather than defeating it \u2014 a broken check, a forced reset, an endpoint that never asked.',
    needles: [
      'authentication bypass', 'improper authentication', 'access control bypass', 'authorization bypass',
      'auth bypass', 'login bypass', 'anonymous access', 'password reset', 'session hijacking', 'privilege bypass',
      'configuration export'
    ],
    groups: ['authentication_bypass', 'access_control'],
    categories: []
  },
  {
    id: 'ssrf',
    risk: 10,
    short: 'SSRF',
    label: 'Server-side request forgery',
    blurb: 'Making your server fetch a URL on the attacker\u2019s behalf, to reach what only it can reach \u2014 cloud metadata, internal services.',
    needles: ['server side request forgery', 'ssrf'],
    groups: ['ssrf'],
    categories: []
  },
  {
    id: 'dos',
    risk: 14,
    short: 'DoS',
    label: 'Denial of service',
    blurb: 'Trying to take the service down rather than get in. Judge it on whether the service stayed up.',
    needles: ['denial of service', 'dos', 'ddos', 'flood', 'resource exhaustion', 'slowloris', 'amplification'],
    groups: ['dos', 'ddos', 'flood'],
    categories: ['dos', 'flood']
  },
  {
    id: 'mitm',
    risk: 16,
    short: 'Weak crypto',
    label: 'Interception & weak crypto',
    blurb: 'Attacking the channel instead of the endpoint: an obsolete protocol, a downgrade, a certificate that should not validate.',
    needles: ['man in the middle', 'mitm', 'sslv2', 'sslv3', 'downgrade', 'weak cipher', 'poodle', 'heartbleed', 'ssl stripping', 'certificate spoofing'],
    groups: ['mitm'],
    categories: []
  },
  {
    id: 'memory',
    risk: 13,
    short: 'Memory corruption',
    label: 'Memory corruption',
    blurb: 'Overflowing a buffer to crash the process or steer it. Older software and appliance firmware are the usual targets.',
    needles: ['buffer overflow', 'memory corruption', 'memory leak', 'out of bounds', 'use after free', 'heap overflow', 'stack overflow', 'integer overflow', 'double free'],
    groups: ['overflow'],
    categories: ['overflow']
  },
  {
    id: 'upload',
    risk: 5,
    short: 'File upload',
    label: 'Malicious file upload',
    blurb: 'Putting a file on the server that it will later execute \u2014 a web shell is the classic one.',
    needles: ['malicious file upload', 'file upload', 'unrestricted upload', 'web shell', 'webshell'],
    groups: ['file_upload', 'webshell'],
    categories: ['file-upload']
  },
  {
    id: 'info_disclosure',
    risk: 12,
    short: 'Info disclosure',
    label: 'Information disclosure',
    blurb: 'Collecting detail the server should not volunteer: versions, stack traces, debug endpoints, internal paths. Often the step before a targeted exploit.',
    needles: ['information disclosure', 'information leakage', 'info leak', 'xdebug', 'directory indexing', 'file access', 'access attempt', 'data leak', 'exposure of sensitive', 'debug mode'],
    groups: ['information_leak', 'info_leak'],
    categories: ['info-leak', 'data-loss']
  },
  {
    id: 'privilege_escalation',
    risk: 9,
    short: 'Privilege escalation',
    label: 'Privilege escalation',
    blurb: 'Already has a foothold and is reaching for root or administrator.',
    needles: ['privilege escalation', 'privilege elevation', 'local privilege', 'setuid abuse'],
    groups: ['privilege_escalation', 'privilege_abuse'],
    categories: ['privilege-escalation']
  },
  {
    id: 'web_other',
    risk: 17,
    short: 'Web, untyped',
    label: 'Web attack, type not stated',
    blurb: 'The WAF or IPS was sure enough to act but did not name a class. Worth a look when the count climbs: these are real blocks, only unlabelled.',
    needles: ['malicious payload', 'suspicious http', 'suspicious request', 'parameter tampering', 'http parser', 'request smuggling', 'response splitting', 'web attack', 'forbidden request', 'abuse of functionality', 'detection evasion', 'non browser client', 'protocol anomaly'],
    groups: ['web_attack', 'waf', 'attack', 'paloalto_attack'],
    categories: ['vulnerability', 'protocol-anomaly', 'web-attack'],
    unnamed: true
  }
];

export const ATTACK_TYPE_BY_ID = new Map(ATTACK_TYPES.map((type) => [type.id, type]));

/** Lower-case, strip punctuation to single spaces, pad, so a needle matches whole words only. */
function normalise(value: string): string {
  return ` ${value.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim()} `;
}

/**
 * The class named by a piece of free text: an IPS signature name, an F5 violation, a rule
 * description. Returns null when the text names no class, which is the honest answer for
 * "Session dropped" or "PNG File Chunk Length Abnormal".
 */
export function classifyText(text: string | null | undefined): AttackTypeId | null {
  if (!text) return null;
  const hay = normalise(text);
  for (const type of ATTACK_TYPES) {
    if (type.raw?.some((pattern) => pattern.test(text))) return type.id;
    if (type.needles.some((needle) => hay.includes(` ${needle} `))) return type.id;
  }
  return null;
}

/** The class a rule's own Wazuh groups name, highest priority first. */
export function classifyGroups(groups: string[]): AttackTypeId | null {
  const wanted = new Set(groups.map((group) => group.toLowerCase()));
  for (const type of ATTACK_TYPES) if (type.groups.some((group) => wanted.has(group))) return type.id;
  return null;
}

/** The class a vendor's own category names. Blunt, but set on every Palo Alto THREAT alert. */
export function classifyCategory(category: string | null | undefined): AttackTypeId | null {
  if (!category) return null;
  const key = category.toLowerCase().trim();
  for (const type of ATTACK_TYPES) if (type.categories.includes(key)) return type.id;
  return classifyText(category);
}
