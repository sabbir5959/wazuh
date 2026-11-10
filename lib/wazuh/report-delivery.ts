import { readStore as readNotificationStore } from './notification-settings';
import { postDiscord, type DiscordResult } from './notifier';
import { appendRun, currentSlot, periodMs, readPlatformStore, withPlatformStore, type PlatformSettings } from './platform-settings';
import { getReport, type Report } from './report';

// Posts a short SOC summary of a report period to the Discord webhook set up on the Notifications
// page. Runs on a daily / weekly schedule (from the notifier's minute timer) or on demand.

const fmt = (value: number) => value.toLocaleString('en-US');
const clip = (text: string, max: number) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);
const TONE_ICON = { bad: '🔴', warn: '🟠', good: '🟢', info: '🔵' } as const;

function periodLabel(start: string, end: string, timezone: string) {
  const format = new Intl.DateTimeFormat('en-GB', { timeZone: timezone, day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  return `${format.format(new Date(start))} → ${format.format(new Date(end))} (${timezone})`;
}

export function summaryEmbed(report: Report, settings: PlatformSettings, title: string) {
  const fields: Array<{ name: string; value: string; inline: boolean }> = [];
  if (report.alerts.ok) {
    const alerts = report.alerts.data;
    const change = alerts.changePct == null ? '' : ` (${alerts.changePct > 0 ? '+' : ''}${alerts.changePct}% vs previous)`;
    fields.push({ name: 'Alerts', value: `${fmt(alerts.total)}${change}`, inline: true });
    fields.push({ name: 'Critical / High', value: `${fmt(alerts.severity.critical)} / ${fmt(alerts.severity.high)}`, inline: true });
    fields.push({ name: 'Agents with alerts', value: fmt(alerts.affectedAgents), inline: true });
    if (alerts.criticalRules.length) {
      fields.push({ name: 'Top critical rules', value: clip(alerts.criticalRules.slice(0, 3).map((rule) => `• ${rule.description} — ${fmt(rule.count)}`).join('\n'), 1000), inline: false });
    }
    if (alerts.topAgents.length) {
      fields.push({ name: 'Busiest agents', value: clip(alerts.topAgents.slice(0, 3).map((agent) => `• ${agent.agent} — ${fmt(agent.count)}`).join('\n'), 1000), inline: false });
    }
  } else {
    fields.push({ name: 'Alerts', value: 'Unavailable', inline: true });
  }
  if (report.incidents.ok) {
    const incidents = report.incidents.data;
    fields.push({ name: 'Incidents', value: `${incidents.created} new · ${incidents.closed} closed · ${incidents.openNow} open`, inline: false });
  }
  if (report.agents.ok) {
    const agents = report.agents.data;
    fields.push({ name: 'Agents', value: `${agents.active}/${agents.total} active${agents.disconnected ? ` · ${agents.disconnected} disconnected` : ''}`, inline: true });
  }
  if (report.vulnerabilities.ok) {
    fields.push({ name: 'Critical CVEs', value: fmt(report.vulnerabilities.data.severity.critical ?? 0), inline: true });
  }

  const link = settings.dashboardUrl ? `${settings.dashboardUrl}/reports?${new URLSearchParams({ from: report.window.start, to: report.window.end })}` : undefined;
  const highlights = report.highlights.slice(0, 5).map((item) => `${TONE_ICON[item.tone]} ${item.text}`).join('\n');
  const critical = report.alerts.ok ? report.alerts.data.severity.critical : 0;
  return {
    title: clip(`📊 ${title}`, 250),
    url: link,
    description: clip(`${periodLabel(report.window.start, report.window.end, settings.timezone)}${highlights ? `\n\n${highlights}` : ''}`, 3500),
    color: critical ? 0xe20a0a : 0x152d52,
    fields: fields.slice(0, 25),
    timestamp: report.generatedAt,
    footer: { text: `${settings.orgName} SOC · Wazuh` }
  };
}

async function deliver(start: string, end: string, kind: 'scheduled' | 'manual', title: string): Promise<DiscordResult> {
  const [{ settings: notify }, { settings }] = await Promise.all([readNotificationStore(), readPlatformStore()]);
  const period = periodLabel(start, end, settings.timezone);
  let result: DiscordResult;
  if (!notify.discord.webhookUrl) {
    result = { ok: false, error: 'No Discord webhook is set up. Add one on the Notifications page.' };
  } else {
    try {
      const report = await getReport({ start, end });
      result = await postDiscord(notify.discord.webhookUrl, { embeds: [summaryEmbed(report, settings, title)] });
    } catch (error) {
      console.error('Report delivery failed', error);
      result = { ok: false, error: 'The report could not be built' };
    }
  }
  await withPlatformStore((store) => appendRun(store.state, { at: new Date().toISOString(), ok: result.ok, kind, period, ...(result.ok ? {} : { error: result.error }) }));
  return result;
}

export function sendReportNow(start: string, end: string) {
  return deliver(start, end, 'manual', 'SOC summary');
}

let running = false;

export async function runReportScheduleOnce() {
  if (running) return;
  running = true;
  try {
    const { settings, state } = await readPlatformStore();
    const schedule = settings.reportSchedule;
    if (!schedule.enabled) return;
    const slot = currentSlot(schedule, settings.timezone);
    if (!slot || (state.lastSlot && Date.parse(state.lastSlot) >= slot.getTime())) return;
    // Mark the slot first so a slow or failing send is not repeated every minute; failures are logged.
    await withPlatformStore((store) => { store.state.lastSlot = slot.toISOString(); });
    // A slot missed by more than a few hours (server was down) is skipped rather than sent late.
    if (Date.now() - slot.getTime() > 6 * 3_600_000) return;
    const start = new Date(slot.getTime() - periodMs(schedule.frequency)).toISOString();
    await deliver(start, slot.toISOString(), 'scheduled', schedule.frequency === 'weekly' ? 'Weekly SOC summary' : 'Daily SOC summary');
  } catch (error) {
    console.error('Scheduled report failed', error);
  } finally {
    running = false;
  }
}
