// Node-only start-up work, loaded from instrumentation.ts. Kept in its own file so the Edge build of
// instrumentation never pulls in modules that need Node APIs (fs via maxmind, etc.).
import { ensureAdminAccount } from './lib/auth/store';
import { startNotifier } from './lib/wazuh/notifier';
import { runReportScheduleOnce } from './lib/wazuh/report-delivery';
import { runDailyArchiveOnce } from './lib/wazuh/report-archive';

// First start: creates the `admin` account and prints its one-time password to the server log.
ensureAdminAccount().catch((error) => console.error('Could not prepare the admin account', error));

startNotifier([runReportScheduleOnce, runDailyArchiveOnce]);
