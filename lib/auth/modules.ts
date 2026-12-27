// What a role can be given access to. Client-safe (no Node imports): the sidebar, the role editor
// and the middleware all read these lists.
//
// Every page and API route belongs to one module. A role gives each module one level:
//   none – hidden;  view – can open the pages and read data;  edit – can also change things.
// API rule: GET/HEAD need "view", every other method needs "edit".

export const ACCESS_LEVELS = ['none', 'view', 'edit'] as const;
export type Access = (typeof ACCESS_LEVELS)[number];

export const MODULES = [
  { key: 'overview', label: 'Overview & SOC Analysts', group: 'Overview', editable: false },
  { key: 'logs', label: 'All Logs & Alerts', group: 'Monitoring', editable: false },
  { key: 'threatHunting', label: 'Threat Hunting', group: 'Investigation', editable: false },
  { key: 'investigations', label: 'Investigations', group: 'Investigation', editable: false },
  { key: 'network', label: 'Network Analysis', group: 'Investigation', editable: false },
  { key: 'agents', label: 'Agents', group: 'Investigation', editable: true },
  { key: 'vulnerabilities', label: 'Vulnerability Detection', group: 'Security Detection', editable: false },
  { key: 'malware', label: 'Malware Detection', group: 'Security Detection', editable: false },
  { key: 'fim', label: 'File Integrity Monitoring', group: 'Security Detection', editable: false },
  { key: 'mitre', label: 'MITRE ATT&CK', group: 'Security Detection', editable: false },
  { key: 'threatIntel', label: 'Threat Intelligence', group: 'Intelligence', editable: false },
  { key: 'incidents', label: 'Incidents', group: 'Response', editable: true },
  { key: 'response', label: 'Response Actions', group: 'Response', editable: true },
  { key: 'notifications', label: 'Notifications & integrations', group: 'Response', editable: true },
  { key: 'analysis', label: 'Rules & Noise Analysis', group: 'Analysis', editable: false },
  { key: 'ruleset', label: 'Ruleset (rules & decoders)', group: 'Analysis', editable: true },
  { key: 'compliance', label: 'Regulatory Compliance', group: 'Compliance', editable: false },
  { key: 'sca', label: 'Configuration Assessment', group: 'Compliance', editable: false },
  { key: 'reports', label: 'Reports, Archive & Escalations', group: 'Reporting', editable: true },
  { key: 'management', label: 'Wazuh Management & Health', group: 'Administration', editable: true },
  { key: 'audit', label: 'Audit Trail', group: 'Administration', editable: false },
  { key: 'users', label: 'Users & Roles', group: 'Administration', editable: true }
] as const;

export type ModuleKey = (typeof MODULES)[number]['key'];
export type Permissions = Record<ModuleKey, Access>;
export const MODULE_KEYS = MODULES.map((item) => item.key) as ModuleKey[];

const RANK: Record<Access, number> = { none: 0, view: 1, edit: 2 };
export const hasLevel = (have: Access | undefined, need: Access) => RANK[have ?? 'none'] >= RANK[need];
export const can = (permissions: Partial<Permissions> | null | undefined, module: ModuleKey, need: Access = 'view') => hasLevel(permissions?.[module], need);

/** Every module at `level` ("edit" stays "view" for modules that have nothing to change). */
export function fullPermissions(level: Access = 'edit'): Permissions {
  return Object.fromEntries(MODULES.map(({ key, editable }) => [key, level === 'edit' && !editable ? 'view' : level])) as Permissions;
}

/** Fills in missing modules as "none", drops unknown keys or levels, and caps view-only modules at "view". */
export function cleanPermissions(input: unknown): Permissions {
  const source = (input && typeof input === 'object' ? input : {}) as Record<string, unknown>;
  return Object.fromEntries(MODULES.map(({ key, editable }) => {
    const level = ACCESS_LEVELS.includes(source[key] as Access) ? (source[key] as Access) : 'none';
    return [key, level === 'edit' && !editable ? 'view' : level];
  })) as Permissions;
}

// --- Which module a path belongs to --------------------------------------------------------------

/** Pages open to every signed-in user, and pages/APIs open to everyone. */
export const SIGNED_IN_PAGES = ['/account', '/no-access'];
export const PUBLIC_PATHS = ['/login', '/api/auth/login'];

const PAGES: Array<{ prefix: string; module: ModuleKey; exact?: boolean }> = [
  { prefix: '/', module: 'overview', exact: true },
  { prefix: '/analyst', module: 'overview' },
  { prefix: '/logs', module: 'logs' },
  { prefix: '/alerts', module: 'logs' },
  { prefix: '/threat-hunting', module: 'threatHunting' },
  { prefix: '/investigations', module: 'investigations' },
  { prefix: '/network', module: 'network' },
  { prefix: '/agents', module: 'agents' },
  { prefix: '/vulnerabilities', module: 'vulnerabilities' },
  { prefix: '/malware', module: 'malware' },
  { prefix: '/fim', module: 'fim' },
  { prefix: '/attacks', module: 'mitre' },
  { prefix: '/mitre', module: 'mitre' },
  { prefix: '/threat-intelligence', module: 'threatIntel' },
  { prefix: '/advisories', module: 'threatIntel' },
  { prefix: '/incidents', module: 'incidents' },
  { prefix: '/response', module: 'response' },
  { prefix: '/notifications', module: 'notifications' },
  { prefix: '/analysis', module: 'analysis' },
  { prefix: '/ruleset', module: 'ruleset' },
  { prefix: '/compliance', module: 'compliance' },
  { prefix: '/sca', module: 'sca' },
  { prefix: '/reports', module: 'reports' },
  { prefix: '/management', module: 'management' },
  { prefix: '/audit', module: 'audit' },
  { prefix: '/users', module: 'users' },
  // My Work holds nothing but incidents assigned to you, and `listAssignees` only offers an
  // incident to a role that can read one — so without that, the page can never fill. Last in the
  // list so it is never anyone's landing page.
  { prefix: '/inbox', module: 'incidents' }
];

// `module` owns the API (its "edit" is needed to change anything). `readers` are the other modules
// whose pages read this API, e.g. the Overview page shows alert, agent and FIM numbers.
const APIS: Array<{ prefix: string; module: ModuleKey; readers?: ModuleKey[] }> = [
  { prefix: '/api/stats', module: 'overview' },
  { prefix: '/api/top-rules', module: 'overview' },
  { prefix: '/api/top-source-ips', module: 'overview' },
  { prefix: '/api/cluster', module: 'overview' },
  { prefix: '/api/alerts', module: 'logs', readers: ['overview', 'agents'] },
  { prefix: '/api/discover', module: 'logs' },
  { prefix: '/api/threat-hunting', module: 'threatHunting' },
  { prefix: '/api/investigations', module: 'investigations', readers: ['incidents'] },
  { prefix: '/api/network', module: 'network' },
  // What is inside a machine — its inventory, device facts and enrolment config — belongs to the
  // Agents module alone. The Overview widening below is for the fleet counts on the dashboard; it
  // must not hand a role that cannot open the Agents page a host's processes, ports or agent keys.
  { prefix: '/api/agents/inventory', module: 'agents' },
  { prefix: '/api/agents/device', module: 'agents' },
  { prefix: '/api/agents/deploy', module: 'agents' },
  { prefix: '/api/agents', module: 'agents', readers: ['overview'] },
  { prefix: '/api/vulnerabilities', module: 'vulnerabilities', readers: ['overview'] },
  { prefix: '/api/malware', module: 'malware', readers: ['overview'] },
  { prefix: '/api/fim', module: 'fim', readers: ['overview'] },
  // Emailing the unblocked list goes out under the organisation's mailbox, so it is a reports
  // right, not a read of the Attacks page. First match wins, so it must precede /api/attacks.
  { prefix: '/api/attacks/unblocked/email', module: 'reports' },
  { prefix: '/api/attacks', module: 'mitre', readers: ['overview'] },
  { prefix: '/api/mitre', module: 'mitre', readers: ['overview'] },
  { prefix: '/api/threat-intelligence', module: 'threatIntel' },
  { prefix: '/api/advisories', module: 'threatIntel' },
  // Aggregate SOC numbers only (no incident detail), so the Shift handover page can show them.
  { prefix: '/api/incidents/metrics', module: 'incidents', readers: ['overview'] },
  { prefix: '/api/incidents', module: 'incidents' },
  { prefix: '/api/notifications', module: 'notifications' },
  { prefix: '/api/analysis', module: 'analysis' },
  { prefix: '/api/ruleset', module: 'ruleset' },
  { prefix: '/api/compliance', module: 'compliance' },
  { prefix: '/api/sca', module: 'sca' },
  { prefix: '/api/reports', module: 'reports' },
  { prefix: '/api/management', module: 'management' },
  { prefix: '/api/audit', module: 'audit' },
  { prefix: '/api/users', module: 'users' },
  { prefix: '/api/roles', module: 'users' }
];

/** APIs any signed-in user may call (status bar, IP location, own account). */
// `/api/management/pulse` is the header health badge: a level and the names of the failing areas
// only. The figures and log lines behind it stay on `/api/management`, which the module guards.
// `/api/my` only ever returns the caller's own rows: the username comes from the session. It stays
// signed-in rather than guarded by `incidents` because marking your own notifications read is a
// POST, and an owner whose role may read incidents but not edit them must still be able to do it.
const SIGNED_IN_APIS = ['/api/health', '/api/geoip', '/api/auth', '/api/management/pulse', '/api/my'];

const matches = (path: string, prefix: string) => path === prefix || path.startsWith(`${prefix}/`);

export type PathRule = { kind: 'public' } | { kind: 'signed-in' } | { kind: 'module'; module: ModuleKey; readers: ModuleKey[] } | { kind: 'unknown' };

export function ruleFor(pathname: string): PathRule {
  if (PUBLIC_PATHS.some((prefix) => matches(pathname, prefix))) return { kind: 'public' };
  if (pathname.startsWith('/api/')) {
    if (SIGNED_IN_APIS.some((prefix) => matches(pathname, prefix))) return { kind: 'signed-in' };
    const api = APIS.find((item) => matches(pathname, item.prefix));
    return api ? { kind: 'module', module: api.module, readers: api.readers ?? [] } : { kind: 'unknown' };
  }
  if (SIGNED_IN_PAGES.some((prefix) => matches(pathname, prefix))) return { kind: 'signed-in' };
  const page = PAGES.find((item) => (item.exact ? pathname === item.prefix : matches(pathname, item.prefix)));
  return page ? { kind: 'module', module: page.module, readers: [] } : { kind: 'signed-in' };
}

/** Whether a role may make this request. Unknown APIs are refused so new routes are never left open. */
export function allowed(permissions: Permissions, pathname: string, method: string) {
  const rule = ruleFor(pathname);
  if (rule.kind === 'public' || rule.kind === 'signed-in') return true;
  if (rule.kind === 'unknown') return false;
  const read = method === 'GET' || method === 'HEAD';
  if (!read) return can(permissions, rule.module, 'edit');
  return can(permissions, rule.module, 'view') || rule.readers.some((reader) => can(permissions, reader, 'view'));
}

/** The module of a page, for the sidebar and the "view only" notice. */
export function pageModule(pathname: string): ModuleKey | null {
  const rule = ruleFor(pathname);
  return rule.kind === 'module' && !pathname.startsWith('/api/') ? rule.module : null;
}

/** First page a role can open, for after sign-in or when a page is not allowed. */
export function homeFor(permissions: Permissions) {
  return PAGES.find((page) => can(permissions, page.module, 'view'))?.prefix ?? '/no-access';
}
