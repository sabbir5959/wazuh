import { isManagerConfigured, requestManager, requestManagerText } from './manager-client';

// The Wazuh ruleset, read and written through the Manager API (verified against the 4.14 spec):
//
//   GET    /rules                      every loaded rule, with filters
//   GET    /rules/groups               the group names rules are tagged with
//   GET    /rules/files                the files the ruleset is made of
//   GET    /rules/files/{filename}     one file's XML        (raw=true)
//   PUT    /rules/files/{filename}     write one file        (application/octet-stream)
//   DELETE /rules/files/{filename}     remove a custom file
//   …and the same five for /decoders, plus GET /decoders/parents.
//
// Writing is confined to etc/rules and etc/decoders — the directories Wazuh keeps for your own
// files. Everything under ruleset/ ships with Wazuh, is replaced on upgrade, and is read-only here.

export class RulesetError extends Error {}

export const RULESET_KINDS = ['rules', 'decoders'] as const;
export type RulesetKind = (typeof RULESET_KINDS)[number];

/** Where a file lives. "Yours" is etc/, which survives upgrades; "stock" is Wazuh's own ruleset/. */
export const CUSTOM_DIR: Record<RulesetKind, string> = { rules: 'etc/rules', decoders: 'etc/decoders' };

export type RulesetFile = {
  filename: string;
  relativeDirname: string;
  status: string;
  custom: boolean;
};

export type RulesetRule = RulesetFile & {
  id: string;
  level: number;
  description: string;
  groups: string[];
  mitre: string[];
  compliance: Record<string, string[]>;
  details: Record<string, unknown>;
};

export type RulesetDecoder = RulesetFile & {
  name: string;
  position: number;
  parent: string | null;
  details: Record<string, unknown>;
};

export type RulesetPage<T> = { items: T[]; total: number; limit: number; offset: number };

const MAX_FILE_BYTES = 512 * 1024;
const COMPLIANCE_KEYS = ['pci_dss', 'gdpr', 'hipaa', 'nist_800_53', 'tsc', 'gpg13'];
// The API spells a few fields differently between its schema and its examples; read both.
const ALT_COMPLIANCE: Record<string, string> = { nist_800_53: 'nist-800-53', pci_dss: 'pci' };

function ready() {
  if (!isManagerConfigured()) throw new RulesetError('The Wazuh Manager API is not configured, so the ruleset cannot be read.');
}

const strings = (value: unknown) => (Array.isArray(value) ? value.map(String) : []);
const isCustom = (dirname: string) => dirname.startsWith('etc/');

/**
 * A filename safe to put in a URL path. Wazuh only ever has flat .xml files in these directories,
 * so anything with a slash or a traversal segment is refused before it reaches the manager.
 */
export function checkFilename(filename: string) {
  const name = filename.trim();
  if (!/^[A-Za-z0-9._-]+\.xml$/.test(name) || name.includes('..')) {
    throw new RulesetError('A file name must be plain letters, numbers, dot, dash or underscore, ending in .xml');
  }
  return name;
}

type ApiList<T> = { data?: { affected_items?: T[]; total_affected_items?: number; failed_items?: Array<{ error?: { message?: string } }> }; message?: string };

function listOf<T>(body: ApiList<T>, fallback: string): { items: T[]; total: number } {
  const data = body.data ?? {};
  if (!data.affected_items && data.failed_items?.length) throw new RulesetError(data.failed_items[0].error?.message || fallback);
  return { items: data.affected_items ?? [], total: data.total_affected_items ?? data.affected_items?.length ?? 0 };
}

export type RuleQuery = {
  search?: string;
  group?: string;
  /** A single level ("12") or an interval ("8-11"), exactly as the API takes it. */
  level?: string;
  filename?: string;
  relativeDirname?: string;
  limit?: number;
  offset?: number;
};

function listParams(query: RuleQuery) {
  const params = new URLSearchParams({ limit: String(Math.min(Math.max(query.limit ?? 100, 1), 500)), offset: String(Math.max(query.offset ?? 0, 0)) });
  if (query.search) params.set('search', query.search.slice(0, 200));
  if (query.group) params.set('group', query.group);
  if (query.level) params.set('level', query.level);
  if (query.filename) params.set('filename', query.filename);
  if (query.relativeDirname) params.set('relative_dirname', query.relativeDirname);
  return params;
}

export async function listRules(query: RuleQuery = {}): Promise<RulesetPage<RulesetRule>> {
  ready();
  const params = listParams(query);
  params.set('sort', '+id');
  const response = await requestManager<ApiList<Record<string, any>>>(`/rules?${params}`);
  const { items, total } = listOf(response.data, 'The rules could not be read');
  return {
    total,
    limit: Number(params.get('limit')),
    offset: Number(params.get('offset')),
    items: items.map((item) => {
      const relativeDirname = String(item.relative_dirname ?? '');
      return {
        id: String(item.id ?? ''),
        level: Number(item.level ?? 0),
        description: String(item.description ?? ''),
        filename: String(item.filename ?? ''),
        relativeDirname,
        custom: isCustom(relativeDirname),
        status: String(item.status ?? ''),
        groups: strings(item.groups),
        mitre: strings(item.mitre),
        compliance: Object.fromEntries(
          COMPLIANCE_KEYS.map((key) => [key, strings(item[key] ?? item[ALT_COMPLIANCE[key] ?? key])]).filter(([, values]) => (values as string[]).length)
        ),
        details: item.details && typeof item.details === 'object' ? item.details : {}
      };
    })
  };
}

export async function listDecoders(query: RuleQuery = {}): Promise<RulesetPage<RulesetDecoder>> {
  ready();
  const params = listParams(query);
  params.delete('group');
  params.delete('level');
  params.set('sort', '+filename');
  const response = await requestManager<ApiList<Record<string, any>>>(`/decoders?${params}`);
  const { items, total } = listOf(response.data, 'The decoders could not be read');
  return {
    total,
    limit: Number(params.get('limit')),
    offset: Number(params.get('offset')),
    items: items.map((item) => {
      const relativeDirname = String(item.relative_dirname ?? '');
      const details = item.details && typeof item.details === 'object' ? item.details : {};
      return {
        name: String(item.name ?? ''),
        position: Number(item.position ?? 0),
        parent: details.parent ? String(details.parent) : null,
        filename: String(item.filename ?? ''),
        relativeDirname,
        custom: isCustom(relativeDirname),
        status: String(item.status ?? ''),
        details
      };
    })
  };
}

/** Every group name the ruleset uses, so rules can be browsed by what they are about. */
export async function listRuleGroups(): Promise<string[]> {
  ready();
  const response = await requestManager<ApiList<string>>('/rules/groups?limit=5000&sort=%2B');
  return listOf(response.data, 'The rule groups could not be read').items.map(String).sort((a, b) => a.localeCompare(b));
}

export async function listFiles(kind: RulesetKind): Promise<RulesetFile[]> {
  ready();
  const response = await requestManager<ApiList<Record<string, any>>>(`/${kind}/files?limit=500&sort=%2Bfilename`);
  return listOf(response.data, `The ${kind} files could not be read`).items.map((item) => {
    // The spec's schema says `filename` while its example says `file`; accept either.
    const relativeDirname = String(item.relative_dirname ?? '');
    return { filename: String(item.filename ?? item.file ?? ''), relativeDirname, status: String(item.status ?? ''), custom: isCustom(relativeDirname) };
  }).filter((item) => item.filename);
}

/** The XML of one file, exactly as it is on disk. */
export async function readFile(kind: RulesetKind, filename: string, relativeDirname?: string): Promise<string> {
  ready();
  const name = checkFilename(filename);
  const params = new URLSearchParams({ raw: 'true' });
  if (relativeDirname) params.set('relative_dirname', relativeDirname);
  // raw=true answers with the file itself rather than the usual JSON envelope, so the body is
  // taken unparsed; asking for JSON here would throw on the first '<'.
  const response = await requestManagerText(`/${kind}/files/${encodeURIComponent(name)}?${params}`);
  if (response.text.trimStart().startsWith('<')) return response.text;
  throw new RulesetError('The manager did not return the file contents');
}

/**
 * Writes one of your own files. Only etc/ is writable: a stock Wazuh file would be overwritten on
 * the next upgrade, so silently letting someone edit one would lose their work.
 */
export async function writeFile(kind: RulesetKind, filename: string, xml: string): Promise<string> {
  ready();
  const name = checkFilename(filename);
  const body = xml.replace(/\r\n/g, '\n').trim();
  if (!body) throw new RulesetError('The file is empty');
  if (Buffer.byteLength(body, 'utf8') > MAX_FILE_BYTES) throw new RulesetError('A ruleset file must be 512 KB or smaller');
  if (!body.startsWith('<')) throw new RulesetError('A ruleset file has to start with an XML tag, such as <group>');

  const params = new URLSearchParams({ overwrite: 'true', relative_dirname: CUSTOM_DIR[kind] });
  const response = await requestManager<ApiList<string>>(`/${kind}/files/${encodeURIComponent(name)}?${params}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: `${body}\n`
  });
  const failed = response.data?.data?.failed_items?.[0]?.error?.message;
  if (failed) throw new RulesetError(failed);
  return response.data?.message ?? 'Saved';
}

export async function deleteFile(kind: RulesetKind, filename: string): Promise<string> {
  ready();
  const name = checkFilename(filename);
  const params = new URLSearchParams({ relative_dirname: CUSTOM_DIR[kind] });
  const response = await requestManager<ApiList<string>>(`/${kind}/files/${encodeURIComponent(name)}?${params}`, { method: 'DELETE' });
  const failed = response.data?.data?.failed_items?.[0]?.error?.message;
  if (failed) throw new RulesetError(failed);
  return response.data?.message ?? 'Deleted';
}

export type ValidationResult = { ok: boolean; errors: string[] };

/**
 * Asks the manager whether its configuration and ruleset still parse. Run after every write: a
 * malformed rule file stops analysisd from starting, and that is a silent SOC outage.
 */
export async function validateConfiguration(): Promise<ValidationResult> {
  ready();
  const response = await requestManager<{ data?: { affected_items?: Array<{ status?: string; details?: unknown[] }>; failed_items?: Array<{ error?: { message?: string }; details?: unknown[] }> } }>(
    '/manager/configuration/validation'
  );
  const data = response.data?.data ?? {};
  const item = data.affected_items?.[0];
  if (item?.status === 'OK') return { ok: true, errors: [] };
  const failed = data.failed_items?.[0];
  const errors = [...(failed?.details ?? []), ...(item?.details ?? [])].map(String).filter(Boolean);
  return { ok: false, errors: errors.length ? errors : [failed?.error?.message ?? 'The manager reported an invalid configuration'] };
}
