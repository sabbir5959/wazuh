import { can } from '@/lib/auth/modules';
import { listRoles, listUsers } from '@/lib/auth/store';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { notifyUsers } from '@/lib/wazuh/user-inbox';
import { getBrief, type BriefCve } from './brief';
import { WATCHED_LABELS } from './watch-list';
import { readState, writeState } from './store';

// Tells the analysts when a new advisory lands on one of the products this SOC is asked to watch
// (see watch-list.ts). Runs on the same once-a-minute tick as the other jobs; the
// feeds themselves are cached, so most ticks cost nothing.

const SEEN_KEY = 'watch-seen';
/** Nothing older than this is announced, so a feed backfill cannot wake everyone up. */
const FRESH_MS = 3 * 86_400_000;
/** At most this many per run: a bad day at NVD should not bury the inbox. */
const PER_RUN = 5;
const KEEP = 400;

const label = (row: BriefCve) => row.relevance?.label ?? row.estate?.packages[0] ?? 'your estate';

function watched(row: BriefCve): boolean {
  if (!row.relevance || !WATCHED_LABELS.has(row.relevance.label)) return false;
  const at = Date.parse(row.kev?.addedAt ?? row.publishedAt ?? '');
  return Number.isFinite(at) && Date.now() - at <= FRESH_MS;
}

let running = false;

export async function runAdvisoryWatchOnce(): Promise<void> {
  if (running) return;
  running = true;
  try {
    const brief = await getBrief({ estateAvailable: isIndexerConfigured() });
    const hits = [...brief.actingNow, ...brief.relevant].filter(watched);
    const seen = (await readState<string[]>(SEEN_KEY)) ?? null;

    // First run on a fresh deployment: remember what is already out there and stay quiet.
    if (!seen) {
      await writeState(SEEN_KEY, hits.map((row) => row.cve).slice(0, KEEP));
      return;
    }

    const known = new Set(seen);
    const fresh = hits.filter((row) => !known.has(row.cve)).slice(0, PER_RUN);
    if (!fresh.length) return;

    const [users, roles] = await Promise.all([listUsers(), listRoles()]);
    const allowed = new Set(roles.filter((role) => can(role.permissions, 'threatIntel', 'view')).map((role) => role.id));
    const recipients = users.filter((user) => !user.disabled && allowed.has(user.roleId)).map((user) => user.username);

    await notifyUsers(
      recipients.flatMap((to) =>
        fresh.map((row) => ({
          to,
          by: 'system',
          kind: 'advisory' as const,
          incidentId: row.cve,
          incidentTitle: `${label(row)} — ${row.severity}${row.score ? ` ${row.score}` : ''}`,
          text: row.kev ? `Exploited in the wild. ${row.title || row.summary}` : row.title || row.summary,
          href: '/advisories'
        }))
      )
    );

    await writeState(SEEN_KEY, [...fresh.map((row) => row.cve), ...seen].slice(0, KEEP));
  } catch (error) {
    console.error('Advisory watch failed', error);
  } finally {
    running = false;
  }
}
