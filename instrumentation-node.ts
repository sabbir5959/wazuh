// Node-only start-up work, loaded from instrumentation.ts. Kept in its own file so the Edge build of
// instrumentation never pulls in modules that need Node APIs (fs via maxmind, etc.).
import { ensureAdminAccount, syncBuiltinRoles } from './lib/auth/store';
import { startNotifier } from './lib/wazuh/notifier';
import { runReportScheduleOnce } from './lib/wazuh/report-delivery';
import { runDailyArchiveOnce } from './lib/wazuh/report-archive';
import { runDailyEmailOnce } from './lib/wazuh/report-email';
import { runAdvisoryWatchOnce } from './lib/advisories/watch';

// First start: creates the `admin` account and prints its one-time password to the server log.
// Then bring the built-in role ladder up to date — new seats are added and untouched ones refreshed,
// while a role someone has edited, and every user's own role, are left exactly as they are.
ensureAdminAccount()
  .then(syncBuiltinRoles)
  .then((result) => {
    const parts = [
      result.added.length ? `added ${result.added.join(', ')}` : '',
      result.refreshed.length ? `refreshed ${result.refreshed.length}` : '',
      result.kept.length ? `left your edits on ${result.kept.join(', ')}` : ''
    ].filter(Boolean);
    if (parts.length) console.log(`[roles] ${parts.join(' · ')}`);
  })
  .catch((error) => console.error('Could not prepare accounts and roles', error));

startNotifier([runReportScheduleOnce, runDailyArchiveOnce, runDailyEmailOnce, runAdvisoryWatchOnce]);
