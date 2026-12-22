import { jsonOk } from '@/lib/wazuh/api-helpers';
import { runDailyNow } from '@/lib/wazuh/report-archive';
import { archiveError } from '../helpers';
import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

// "Finish the day now": writes today's report from the start of the working day up to this moment,
// so the analyst can read it through and email it from the report's own page. The automatic report
// then skips today, and the timed email leaves a report written by hand alone.
export async function POST() {
  try {
    const record = await runDailyNow();
    const actor = await currentActor();
    await recordAudit({
      actor,
      category: 'reports',
      action: 'report.dailyNow',
      summary: `${actor} finished the day early and wrote "${record.title}"`,
      target: record.id,
      outcome: 'ok',
      detail: { window: `${record.window.start} → ${record.window.end}` }
    });
    return jsonOk({ status: 'connected', item: { id: record.id, title: record.title, window: record.window } });
  } catch (error) {
    return archiveError(error, 'Finishing the day');
  }
}
