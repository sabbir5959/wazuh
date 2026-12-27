import { createHash } from 'node:crypto';
import { getDaemonStartedAt } from './manager-client';
import { isIndexerConfigured, requestIndexer } from './indexer-client';
import { alertsSearchPath } from './indices';
import { readAuditLog } from './audit-log';
import { checkFilename, CUSTOM_DIR, listFiles, listRules, readFile, RulesetError, validateConfiguration, writeFile, type ValidationResult } from './ruleset';

// Turning a Noise Analysis suggestion into an actual edit of the manager's ruleset.
//
// The page used to print a snippet and leave the analyst to paste it into a file by hand, which is
// where the mistakes are: a rule ID already in use, the block dropped outside a <group>, or a
// second noise_suppression group added every time. This module does the same edit the way a
// careful person would — read the file, pick a free ID, put the rule inside the group that is
// already there — and hands back both versions so the edit is confirmed before anything is written.
//
// It writes to a file of its own, not local_rules.xml. Noise suppression is a different kind of
// change from the detection rules someone writes by hand: it is reversible, it is reviewed as a
// set ("what are we hiding, and is any of it worth looking at again?"), and months later nobody
// can tell which rules in a mixed file were put there to quieten the console. One file answers
// that by existing. The manager loads every .xml under etc/rules — the directory is in
// <rule_dir>, with no include list — so a new file needs no change to ossec.conf.

export const SUPPRESSION_FILE = 'noise_suppression.xml';
export const SUPPRESSION_GROUP = 'local,noise_suppression,';
export const pathOf = (file: string) => `/var/ossec/${CUSTOM_DIR.rules}/${file}`;

/** The banner a new suppression file is created with, so the file says what it is for. */
const FILE_HEADER = [
  '<!--',
  '  Noise suppression — maintained from the Noise Analysis page of the SOC dashboard.',
  '',
  '  Every rule in this file is a level 0 child of a noisy rule: the event is still decoded and',
  '  stored in the indexer, but it raises no alert. Nothing else belongs here, so this file on its',
  '  own is the record of what has been silenced and why.',
  '',
  '  To bring a rule back, delete its block and restart the manager.',
  '-->'
].join('\n');

// The range Wazuh reserves for rules of your own. Stock rules never reach into it.
const ID_MIN = 100000;
const ID_MAX = 120000;
const DEFAULT_START = 119900;

/** Raised when the file moved under us between the preview and the save; carries the fresh plan. */
export class SuppressionConflict extends Error {
  constructor(readonly plan: SuppressionPlan) {
    super('The file changed since the preview was made');
  }
}

export type SuppressionTarget = {
  /** The noisy rule to silence. */
  ruleId: string;
  /** Short description, for the comment and the child rule's own description. */
  label: string;
  /** Alerts counted in the analysed window, for the comment. */
  count?: number;
  /** The ID the report suggested. Used when it is free, otherwise the next one that is. */
  preferredId?: string;
  /** Which of your own rule files to write to. Defaults to the dedicated suppression file. */
  file?: string;
  /**
   * Write a companion rule that still alerts when one source produces `frequency` of these within
   * `timeframe` seconds. Null or absent silences the rule outright, which leaves no alert at all.
   */
  correlation?: NoiseCorrelation | null;
};

/** The composite rule written beside a suppression, so a burst is still seen. */
export type NoiseCorrelation = {
  frequency: number;
  timeframe: number;
  level: number;
  /** Seconds the rule stays quiet after firing; 0 leaves the tag out. */
  ignore: number;
  /**
   * 'source' counts per source address, which is what catches one host scanning. It needs the
   * events to carry an address: on a rule that has none, same_source_ip can never group anything
   * and the rule silently never fires — a blind spot dressed up as a safety net. 'any' counts the
   * events however they arrive.
   */
  scope: 'source' | 'any';
};

export const CORRELATION_SCOPES = ['source', 'any'] as const;

const CORRELATION_LIMITS = {
  // Stock Wazuh never goes above 100, and analysisd keeps a bounded list of recent matches, so a
  // threshold far beyond that would quietly never be reached.
  frequency: { min: 2, max: 100 },
  timeframe: { min: 10, max: 86_400 },
  level: { min: 1, max: 15 },
  ignore: { min: 0, max: 7_200 }
} as const;

const round = (value: number, digits = 1) => Number(value.toFixed(digits));
const clamp = (value: number, { min, max }: { min: number; max: number }) => Math.min(Math.max(Math.round(value), min), max);

/** Brings whatever came off the wire into the range analysisd will actually honour. */
export function cleanCorrelation(input: unknown): NoiseCorrelation | null {
  if (!input || typeof input !== 'object') return null;
  const raw = input as Record<string, unknown>;
  const numbers = (['frequency', 'timeframe', 'level', 'ignore'] as const).map((key) => Number(raw[key]));
  if (numbers.slice(0, 3).some((value) => !Number.isFinite(value) || value <= 0)) return null;
  return {
    frequency: clamp(numbers[0], CORRELATION_LIMITS.frequency),
    timeframe: clamp(numbers[1], CORRELATION_LIMITS.timeframe),
    level: clamp(numbers[2], CORRELATION_LIMITS.level),
    ignore: clamp(Number.isFinite(numbers[3]) ? numbers[3] : 0, CORRELATION_LIMITS.ignore),
    scope: raw.scope === 'any' ? 'any' : 'source'
  };
}

export type SuppressionPlan = {
  /** Where the rule goes — etc/rules/<name> — and its full path on the manager. */
  file: string;
  path: string;
  /** Just the file name, for the picker. */
  filename: string;
  childId: string;
  /** The companion rule's ID, when one is being written. */
  correlationId: string | null;
  correlation: NoiseCorrelation | null;
  /** Set when the report's suggested ID was taken and another was picked. */
  requestedId: string | null;
  placement: 'existing-group' | 'new-group' | 'new-file';
  /** Just the lines being added. */
  block: string;
  /** The file as it is now, and as it would be saved. */
  before: string;
  after: string;
  /** 1-based line range of the added lines in `after`, for the preview highlight. */
  added: { start: number; end: number };
  /** A child rule for this rule ID that is already in the file. Level 0 means it is already done. */
  existing: { id: string; level: number } | null;
  /** The same, but in one of your other rule files — local_rules.xml is not the only place. */
  existingElsewhere: { id: string; level: number; file: string } | null;
  /** Hash of `before`: the save is refused if the file has changed since the preview. */
  fingerprint: string;
  notes: string[];
};

export type SuppressionResult = {
  plan: SuppressionPlan;
  written: boolean;
  message: string;
  validation: ValidationResult | null;
};

const xmlEscape = (text: string) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const fingerprintOf = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 32);
/**
 * Blanks out comments while keeping every character position, so a commented-out rule or group is
 * never mistaken for a live one and the offsets still point into the real file. Removing them
 * instead would shift everything after the first comment, and the insert would land mid-tag.
 */
const maskComments = (xml: string) => xml.replace(/<!--[\s\S]*?-->/g, (comment) => comment.replace(/[^\n]/g, ' '));
const attribute = (text: string, name: string) => new RegExp(`\\b${name}\\s*=\\s*"([^"]*)"`).exec(text)?.[1] ?? '';

type FileRule = { id: string; level: number; ifSid: string[]; ifMatchedSid: string; frequency: number; timeframe: number; description: string };

/**
 * The rules in a file. Wazuh rule files are flat — a rule never contains another — so matching to
 * the first closing tag is exact, and it avoids pulling an XML parser in for three attributes.
 */
function parseRules(xml: string): FileRule[] {
  const rules: FileRule[] = [];
  const pattern = /<rule\b([^>]*)>([\s\S]*?)<\/rule>/g;
  for (let match = pattern.exec(xml); match; match = pattern.exec(xml)) {
    const [, attrs, body] = match;
    rules.push({
      id: attribute(attrs, 'id'),
      level: Number(attribute(attrs, 'level') || NaN),
      ifMatchedSid: (/<if_matched_sid>\s*([^<]*?)\s*<\/if_matched_sid>/.exec(body)?.[1] ?? '').trim(),
      frequency: Number(attribute(attrs, 'frequency') || 0),
      timeframe: Number(attribute(attrs, 'timeframe') || 0),
      ifSid: [...body.matchAll(/<if_sid>\s*([^<]*?)\s*<\/if_sid>/g)].flatMap((hit) => hit[1].split(',').map((part) => part.trim()).filter(Boolean)),
      description: (/<description>\s*([\s\S]*?)\s*<\/description>/.exec(body)?.[1] ?? '').replace(/\s+/g, ' ')
    });
  }
  return rules;
}

/** First free ID at or after the suggested one, wrapping once through the whole local range. */
function pickId(used: Set<string>, preferred?: string) {
  const wanted = Number(preferred);
  const start = Number.isInteger(wanted) && wanted >= ID_MIN && wanted <= ID_MAX ? wanted : DEFAULT_START;
  for (let id = start; id <= ID_MAX; id += 1) if (!used.has(String(id))) return String(id);
  for (let id = ID_MIN; id < start; id += 1) if (!used.has(String(id))) return String(id);
  throw new RulesetError(`Every rule ID between ${ID_MIN} and ${ID_MAX} is already in use.`);
}

/**
 * Every ID that must not be reused — what the file holds, plus every custom rule the manager
 * loaded — and whether one of those other files already silences this rule. A rule written but not
 * yet loaded exists only in the file, and a rule in another etc/ file is known only to the
 * manager, so both lists are needed.
 */
async function surveyRules(xml: string, ruleId: string, filename: string) {
  const used = new Set(parseRules(maskComments(xml)).map((rule) => rule.id).filter(Boolean));
  const loaded = await listRules({ relativeDirname: CUSTOM_DIR.rules, limit: 500 }).catch(() => null);
  let elsewhere: SuppressionPlan['existingElsewhere'] = null;
  for (const rule of loaded?.items ?? []) {
    used.add(rule.id);
    if (rule.filename === filename) continue;
    // The API gives if_sid as it is written in the XML, which may be a comma-separated list.
    const ifSid = String((rule.details as { if_sid?: unknown }).if_sid ?? '').split(',').map((part) => part.trim());
    if (ifSid.includes(ruleId) && (elsewhere === null || rule.level < elsewhere.level)) {
      elsewhere = { id: rule.id, level: rule.level, file: `${rule.relativeDirname}/${rule.filename}` };
    }
  }
  return { used, loadedKnown: loaded !== null, elsewhere };
}

const minutesOf = (seconds: number) => (seconds % 60 === 0 ? `${seconds / 60} minute${seconds === 60 ? '' : 's'}` : `${seconds} seconds`);

/**
 * The block that goes into the file: the level 0 rule that stops the alert, and — when one was
 * asked for — the composite rule that puts an alert back for the pattern worth seeing. Wazuh
 * matches `if_matched_sid` against level 0 rules; its own ruleset does this in a dozen places
 * (rule 60013 over 60010, for one), so the pair behaves the way it reads.
 */
function buildBlock(childId: string, correlationId: string | null, target: SuppressionTarget) {
  const indent = '  ';
  const label = xmlEscape(target.label);
  const volume = target.count && target.count > 0 ? `~${target.count.toLocaleString('en-US')} alerts in the analysed window` : 'flagged by Noise Analysis';
  const lines = [
    `${indent}<!-- Noise Analysis: ${label} — ${volume} -->`,
    `${indent}<rule id="${childId}" level="0">`,
    `${indent}  <if_sid>${xmlEscape(target.ruleId)}</if_sid>`,
    `${indent}  <description>Noise suppressed: ${label}</description>`,
    `${indent}</rule>`
  ];
  const correlation = target.correlation;
  if (correlation && correlationId) {
    lines.push(
      '',
      `${indent}<!-- The per-event alert is gone; ${correlation.scope === 'source' ? 'a burst from one source' : 'a burst of them'} is not -->`,
      `${indent}<rule id="${correlationId}" level="${correlation.level}" frequency="${correlation.frequency}" timeframe="${correlation.timeframe}">`,
      `${indent}  <if_matched_sid>${childId}</if_matched_sid>`,
      ...(correlation.scope === 'source' ? [`${indent}  <same_source_ip />`] : []),
      ...(correlation.ignore > 0 ? [`${indent}  <ignore>${correlation.ignore}</ignore>`] : []),
      `${indent}  <description>${label}: ${correlation.frequency}+${correlation.scope === 'source' ? ' from one source' : ''} in ${minutesOf(correlation.timeframe)}</description>`,
      `${indent}</rule>`
    );
  }
  return lines.join('\n');
}

/** The noise_suppression group already in the file, if there is one. */
function findGroup(xml: string) {
  const pattern = /<group\b([^>]*)>([\s\S]*?)<\/group>/g;
  for (let match = pattern.exec(xml); match; match = pattern.exec(xml)) {
    if (attribute(match[1], 'name').includes('noise_suppression')) {
      const inner = match.index + match[0].indexOf('>') + 1;
      return { closeAt: match.index + match[0].lastIndexOf('</group>'), innerStart: inner };
    }
  }
  return null;
}

function merge(before: string, block: string, placement: SuppressionPlan['placement'], closeAt: number) {
  if (placement === 'new-file') {
    const opening = `${FILE_HEADER}\n\n<group name="${SUPPRESSION_GROUP}">\n\n`;
    return { after: `${opening}${block}\n\n</group>\n`, insertAt: opening.length };
  }
  if (placement === 'existing-group') {
    // Keep the rule inside the group that is already there rather than opening a second one.
    const head = before.slice(0, closeAt).replace(/[ \t]*\n+$/, '');
    const tail = before.slice(closeAt);
    const text = `${head}\n\n${block}\n\n`;
    return { after: `${text}${tail}`, insertAt: `${head}\n\n`.length };
  }
  const head = before.replace(/\s+$/, '');
  const opening = `${head}\n\n<group name="${SUPPRESSION_GROUP}">\n\n`;
  return { after: `${opening}${block}\n\n</group>\n`, insertAt: opening.length };
}

const lineOf = (text: string, index: number) => text.slice(0, index).split('\n').length;

/**
 * Works out the exact edit without making it. Everything the confirmation screen shows — the ID
 * picked, where the rule lands, both versions of the file — comes from here, so what is confirmed
 * is what gets written.
 */
export async function planSuppression(target: SuppressionTarget): Promise<SuppressionPlan> {
  if (!/^\d{1,8}$/.test(target.ruleId)) throw new RulesetError('A rule ID is digits only');
  const label = target.label.replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 150) || `Rule ${target.ruleId}`;
  const filename = checkFilename(target.file?.trim() || SUPPRESSION_FILE);

  // Asking the manager which files exist, rather than reading and treating a failure as "missing",
  // so a manager that is merely unreachable never ends up overwriting a file that was there.
  const files = await listFiles('rules');
  const present = files.some((file) => file.filename === filename && file.relativeDirname === CUSTOM_DIR.rules);
  // Only etc/rules is writable, and only the dedicated file may be conjured out of nothing: being
  // asked for a name that is not there and is not ours is a mistake, not a request to create it.
  if (!present && filename !== SUPPRESSION_FILE) {
    const stock = files.find((file) => file.filename === filename);
    throw new RulesetError(stock ? `${filename} is a stock Wazuh file, so it cannot be written to.` : `There is no ${CUSTOM_DIR.rules}/${filename}.`);
  }
  const before = present ? await readFile('rules', filename, CUSTOM_DIR.rules) : '';

  const masked = maskComments(before);
  const existingChild = parseRules(masked).find((rule) => rule.ifSid.includes(target.ruleId)) ?? null;
  const { used, loadedKnown, elsewhere } = await surveyRules(before, target.ruleId, filename);
  const correlation = cleanCorrelation(target.correlation);
  const childId = pickId(used, target.preferredId);
  // The companion rule needs an ID of its own, and the suppression rule has just taken one.
  const correlationId = correlation ? pickId(new Set([...used, childId]), String(Number(childId) + 1)) : null;

  const group = present ? findGroup(masked) : null;
  const placement: SuppressionPlan['placement'] = !present ? 'new-file' : group ? 'existing-group' : 'new-group';
  const block = buildBlock(childId, correlationId, { ...target, label, correlation });
  const { after, insertAt } = merge(before, block, placement, group?.closeAt ?? 0);

  const notes: string[] = [];
  if (placement === 'new-file') notes.push(`${pathOf(filename)} does not exist yet. It is created with this rule in it, and the manager loads it without any change to ossec.conf.`);
  if (placement === 'new-group') notes.push(`A <group name="${SUPPRESSION_GROUP}"> block is added at the end of the file. Later suppressions go inside it.`);
  if (target.preferredId && target.preferredId !== childId) notes.push(`Rule ID ${target.preferredId} is taken, so ${childId} is used.`);
  if (!loadedKnown) notes.push('The manager could not be asked which rules it already loaded, so the ID was checked against this file alone.');
  if (elsewhere) notes.push(`Rule ${elsewhere.id} in ${elsewhere.file} already builds on this rule at level ${elsewhere.level}.`);
  notes.push('Level 0 keeps the event decoded and stored, but stops the alert. The events stay searchable in Discover and Threat Hunting either way.');
  if (correlation && correlationId) {
    notes.push(
      correlation.scope === 'source'
        ? `Rule ${correlationId} still raises a level ${correlation.level} alert when one source produces ${correlation.frequency} of these within ${minutesOf(correlation.timeframe)}.`
        : `Rule ${correlationId} still raises a level ${correlation.level} alert when ${correlation.frequency} of these happen within ${minutesOf(correlation.timeframe)}, wherever they come from.`
    );
    if (correlation.ignore > 0) notes.push(`After it fires it stays quiet for ${minutesOf(correlation.ignore)} — that pause is rule-wide, not per source, so a second source burst in that window is missed.`);
  } else {
    notes.push('No companion alert: nothing about this rule will be alerted on until the suppression is removed.');
  }

  return {
    file: `${CUSTOM_DIR.rules}/${filename}`,
    path: pathOf(filename),
    filename,
    childId,
    correlationId,
    correlation,
    requestedId: target.preferredId && target.preferredId !== childId ? target.preferredId : null,
    placement,
    block,
    before,
    after,
    added: { start: lineOf(after, insertAt), end: lineOf(after, insertAt) + block.split('\n').length - 1 },
    existing: existingChild ? { id: existingChild.id, level: existingChild.level } : null,
    existingElsewhere: elsewhere,
    fingerprint: fingerprintOf(before),
    notes
  };
}

/**
 * Writes the planned edit. The plan is made again here from the file as it is now: `fingerprint`
 * is the one the analyst confirmed, and a mismatch means someone else edited the file in between,
 * so the save is refused and the fresh plan comes back for them to look at again.
 */
export async function applySuppression(target: SuppressionTarget & { fingerprint?: string }): Promise<SuppressionResult> {
  const plan = await planSuppression(target);
  const done = plan.existing?.level === 0 ? { id: plan.existing.id, file: plan.file } : plan.existingElsewhere?.level === 0 ? { id: plan.existingElsewhere.id, file: plan.existingElsewhere.file } : null;
  if (done) {
    return { plan, written: false, message: `Rule ${target.ruleId} is already suppressed by rule ${done.id} in ${done.file}. Nothing was changed.`, validation: null };
  }
  if (target.fingerprint && target.fingerprint !== plan.fingerprint) throw new SuppressionConflict(plan);

  const message = await writeFile('rules', plan.filename, plan.after);
  // A failure here only means the check could not be run; the file is already written.
  const validation = await validateConfiguration().catch((error) => ({ ok: false, errors: [error instanceof Error ? error.message : 'The check could not be run'] }));
  return { plan, written: true, message, validation };
}

// --- What has already been silenced -------------------------------------------------------------

export type Suppression = {
  childId: string;
  /** The noisy rules this one silences. */
  targetIds: string[];
  description: string;
  level: number;
  file: string;
  /**
   * The composite rule watching this suppression, if there is one. Null means the rule is silenced
   * with nothing left in its place — which is worth seeing in a list, not only at the moment of
   * writing it.
   */
  watch: { id: string; frequency: number; timeframe: number; level: number } | null;
  /** When this dashboard wrote it. Null for a rule someone added by hand. */
  writtenAt: string | null;
};

export type SuppressionList = {
  file: string;
  path: string;
  exists: boolean;
  items: Suppression[];
  /** How many are silenced with no companion alert behind them. */
  unwatched: number;
  /**
   * Whether the rules on disk have reached analysisd. The Wazuh API serves /rules by reading the
   * files, not by asking analysisd what it loaded, so a rule appears there the moment it is
   * written — which would make "is it live?" always answer yes. The honest comparison is when
   * analysisd last started against when this dashboard last changed the ruleset.
   */
  restartNeeded: boolean;
  analysisdStartedAt: string | null;
  lastChangeAt: string | null;
};

/**
 * When each suppression was written, from this dashboard's own audit log, and when the ruleset was
 * last touched at all. The audit log is the only record of *when*: the Wazuh API will say a rule
 * exists but not when it appeared.
 */
async function rulesetHistory(): Promise<{ lastChangeAt: string | null; writtenAt: Map<string, string> }> {
  const page = await readAuditLog({
    start: new Date(Date.now() - 90 * 86_400_000).toISOString(),
    category: 'management',
    limit: 2000
  }).catch(() => null);
  // Entries come back newest first, so the first time a child rule is seen is its latest write.
  const written = new Map<string, string>();
  let lastChangeAt: string | null = null;
  for (const entry of page?.entries ?? []) {
    if (entry.outcome !== 'ok') continue;
    if (entry.action !== 'ruleset.suppress' && entry.action !== 'ruleset.write') continue;
    lastChangeAt ??= entry.at;
    const childId = entry.detail?.childId;
    if (typeof childId === 'string' && !written.has(childId)) written.set(childId, entry.at);
  }
  return { lastChangeAt, writtenAt: written };
}

const unescape = (text: string) => text.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&');

/**
 * Every noise suppression in place: the dedicated file read straight off disk, plus any level 0
 * child rule the manager loaded from another of your files. Reading the file as well as asking the
 * manager is what makes a rule saved-but-not-yet-loaded visible — that gap is the whole reason a
 * restart gets forgotten.
 */
export async function listSuppressions(file?: string): Promise<SuppressionList> {
  const filename = checkFilename(file?.trim() || SUPPRESSION_FILE);
  const files = await listFiles('rules');
  const exists = files.some((entry) => entry.filename === filename && entry.relativeDirname === CUSTOM_DIR.rules);
  const xml = exists ? await readFile('rules', filename, CUSTOM_DIR.rules).catch(() => '') : '';
  const [loaded, startedAt, history] = await Promise.all([
    listRules({ relativeDirname: CUSTOM_DIR.rules, limit: 500 }).catch(() => null),
    getDaemonStartedAt('analysisd').catch(() => null),
    rulesetHistory()
  ]);
  const changedAt = history.lastChangeAt;

  const fileRules = parseRules(maskComments(xml));
  // A composite rule names the suppression it watches through if_matched_sid.
  const watchers = new Map<string, FileRule>();
  for (const rule of fileRules) if (rule.ifMatchedSid && rule.frequency) watchers.set(rule.ifMatchedSid, rule);
  for (const rule of (loaded?.items ?? [])) {
    const matched = String((rule.details as { if_matched_sid?: unknown }).if_matched_sid ?? '').trim();
    const frequency = Number((rule.details as { frequency?: unknown }).frequency ?? 0);
    if (matched && frequency && !watchers.has(matched)) {
      watchers.set(matched, { id: rule.id, level: rule.level, ifSid: [], ifMatchedSid: matched, frequency, timeframe: Number((rule.details as { timeframe?: unknown }).timeframe ?? 0), description: rule.description });
    }
  }
  const watchOf = (childId: string) => {
    const found = watchers.get(childId);
    return found ? { id: found.id, frequency: found.frequency, timeframe: found.timeframe, level: found.level } : null;
  };

  const items = new Map<string, Suppression>();
  for (const rule of fileRules) {
    if (rule.level !== 0 || !rule.ifSid.length || !rule.id) continue;
    items.set(`${filename}#${rule.id}`, {
      childId: rule.id,
      targetIds: rule.ifSid,
      description: unescape(rule.description),
      level: rule.level,
      file: `${CUSTOM_DIR.rules}/${filename}`,
      watch: watchOf(rule.id),
      writtenAt: history.writtenAt.get(rule.id) ?? null
    });
  }
  for (const rule of loaded?.items ?? []) {
    if (rule.level !== 0 || rule.filename === filename) continue;
    const ifSid = String((rule.details as { if_sid?: unknown }).if_sid ?? '').split(',').map((part) => part.trim()).filter(Boolean);
    if (!ifSid.length) continue;
    items.set(`${rule.filename}#${rule.id}`, {
      childId: rule.id,
      targetIds: ifSid,
      description: rule.description,
      level: rule.level,
      file: `${rule.relativeDirname}/${rule.filename}`,
      watch: watchOf(rule.id),
      writtenAt: history.writtenAt.get(rule.id) ?? null
    });
  }

  const list = [...items.values()].sort((a, b) => a.childId.localeCompare(b.childId));
  return {
    file: `${CUSTOM_DIR.rules}/${filename}`,
    path: pathOf(filename),
    exists,
    items: list,
    unwatched: list.filter((item) => !item.watch).length,
    // Both times are needed to say anything: without them the answer is "no restart needed",
    // which is the quiet default rather than a false alarm.
    restartNeeded: Boolean(startedAt && changedAt && Date.parse(changedAt) > Date.parse(startedAt)),
    analysisdStartedAt: startedAt,
    lastChangeAt: changedAt
  };
}

// --- Did it work? -------------------------------------------------------------------------------

/**
 * A suppression is a promise: these alerts stop, and the burst behind them is still seen. Nothing
 * in Wazuh checks whether the promise held — a rule with a typo in its if_sid is written, loaded
 * and silently does nothing, and the alerts keep coming. This measures it instead of assuming it:
 * the rate of the silenced rule before the suppression took effect against its rate since, and
 * how many times the companion rule has actually fired.
 */
export type SuppressionImpact = {
  childId: string;
  /** When the rule started being enforced: the first analysisd start after it was written. */
  effectiveAt: string;
  hours: number;
  /** Alerts an hour for the silenced rule, over equal-length windows either side. */
  beforePerHour: number | null;
  afterPerHour: number;
  /** Alerts a day no longer reaching the console. Null unless the verdict earns the claim. */
  savedPerDay: number | null;
  /** How many times the companion rule has fired since. */
  caught: number;
  verdict: 'stopped' | 'reduced' | 'no-change' | 'too-early' | 'unknown';
};

const HOUR = 3_600_000;
/** Beyond a week the comparison says more about the week than about the rule. */
const MAX_COMPARE_HOURS = 168;

function verdictFor(before: number | null, after: number, hours: number): SuppressionImpact['verdict'] {
  if (before === null) return 'unknown';
  // Elapsed time is the wrong test. What decides whether the silence means anything is how many
  // alerts the old rate would have produced by now: a rule at 8,000 an hour proves itself in a
  // minute, while one at three a day proves nothing in an afternoon.
  if (before * hours < 10) return 'too-early';
  // Under one an hour is a rounding artefact on a rule that used to run at thousands.
  if (after <= Math.max(1, before * 0.02)) return 'stopped';
  if (after < before * 0.5) return 'reduced';
  return 'no-change';
}

/**
 * One indexer query for every suppression at once: a named filter per rule and period, which is
 * cheaper and far less fragile than a request each.
 */
export async function suppressionImpact(list: SuppressionList): Promise<SuppressionImpact[]> {
  if (!isIndexerConfigured() || !list.items.length) return [];
  const now = Date.now();
  const startedAt = list.analysisdStartedAt ? Date.parse(list.analysisdStartedAt) : null;

  const plans = list.items.flatMap((item) => {
    const written = item.writtenAt ? Date.parse(item.writtenAt) : null;
    // A rule is enforced from the analysisd start that followed its write. With no record of the
    // write, the current analysisd start is the earliest moment we can honestly claim.
    const effective = written && startedAt ? Math.max(written, startedAt) : startedAt ?? written;
    if (!effective || effective > now) return [];
    const hours = Math.min((now - effective) / HOUR, MAX_COMPARE_HOURS);
    return [{ item, effective, written, hours }];
  });
  if (!plans.length) return [];

  const range = (from: number, to: number) => ({ range: { timestamp: { gte: new Date(from).toISOString(), lt: new Date(to).toISOString(), format: 'strict_date_optional_time' } } });
  const forRules = (ids: string[]) => ({ terms: { 'rule.id': ids } });
  const filters: Record<string, unknown> = {};
  for (const plan of plans) {
    const span = Math.max(plan.hours, 1) * HOUR;
    filters[`after__${plan.item.childId}`] = { bool: { filter: [forRules(plan.item.targetIds), range(plan.effective, now)] } };
    // The window before the write, the same length as the window since, so the two rates compare.
    if (plan.written) filters[`before__${plan.item.childId}`] = { bool: { filter: [forRules(plan.item.targetIds), range(plan.written - span, plan.written)] } };
    if (plan.item.watch) filters[`caught__${plan.item.childId}`] = { bool: { filter: [forRules([plan.item.watch.id]), range(plan.effective, now)] } };
  }

  const response = await requestIndexer<{ aggregations?: { periods?: { buckets?: Record<string, { doc_count?: number }> } } }>(alertsSearchPath(), {
    size: 0,
    query: { match_all: {} },
    aggs: { periods: { filters: { filters } } }
  }).catch(() => null);
  const buckets = response?.aggregations?.periods?.buckets;
  if (!buckets) return [];

  return plans.map((plan) => {
    const hours = plan.hours;
    const span = Math.max(hours, 1);
    const count = (prefix: string) => buckets[`${prefix}__${plan.item.childId}`]?.doc_count ?? 0;
    const afterPerHour = round(count('after') / span, 1);
    const beforePerHour = plan.written ? round(count('before') / span, 1) : null;
    const verdict = verdictFor(beforePerHour, afterPerHour, hours);
    return {
      childId: plan.item.childId,
      effectiveAt: new Date(plan.effective).toISOString(),
      hours: round(hours, 1),
      beforePerHour,
      afterPerHour,
      // Only a verdict that says the rule is quieter may claim a saving; anything else reporting
      // one would be a number nobody should add up.
      savedPerDay: beforePerHour !== null && (verdict === 'stopped' || verdict === 'reduced') ? Math.max(0, Math.round((beforePerHour - afterPerHour) * 24)) : null,
      caught: plan.item.watch ? count('caught') : 0,
      verdict
    };
  });
}
