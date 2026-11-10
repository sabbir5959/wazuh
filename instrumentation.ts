// Runs once when the Next.js server starts. Starts the once-a-minute background jobs: pushing
// critical Wazuh alerts to Discord (lib/wazuh/notifier.ts) and the scheduled report summary
// (lib/wazuh/report-delivery.ts). Both do nothing until they are turned on in the dashboard.
export async function register() {
  if (process.env.NEXT_RUNTIME !== 'nodejs') return;
  const { startNotifier } = await import('./lib/wazuh/notifier');
  const { runReportScheduleOnce } = await import('./lib/wazuh/report-delivery');
  startNotifier([runReportScheduleOnce]);
}
