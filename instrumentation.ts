// Runs once when the Next.js server starts. Starts the once-a-minute background jobs: pushing
// critical Wazuh alerts to Discord (lib/wazuh/notifier.ts) and the scheduled report summary
// (lib/wazuh/report-delivery.ts), and saving the end-of-day report (lib/wazuh/report-archive.ts).
// The Discord jobs do nothing until they are turned on in the dashboard.
export async function register() {
  // This exact check lets Next drop the import from the Edge build (see instrumentation-node.ts).
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    await import('./instrumentation-node');
  }
}
