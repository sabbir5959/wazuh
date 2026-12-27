import dgram from 'node:dgram';
import net from 'node:net';
import os from 'node:os';
import type { AlertGroup } from './alert-groups';
import { sendMail } from './mailer';
import { renderTemplate, type Connection } from './integration-catalog';

// One sender per integration. Each takes the alert groups that passed the integration's filters and
// reports back which of them it managed to deliver, so a group is only marked as sent once it
// really left the building. A partial failure keeps the rest for the next run.

export type Delivery = { group: AlertGroup; suppressed: number };

export type SendContext = {
  /** Public base URL of this dashboard, for links in the messages. */
  dashboardUrl: string;
  /** A test send: the wording says so and nothing is recorded against the cooldown. */
  test?: boolean;
};

export type SendOutcome = {
  /** Group keys that were delivered. */
  sentKeys: string[];
  error?: string;
  /** Set when the destination asked us to back off. */
  retryAfterMs?: number;
};

const TIMEOUT_MS = 10_000;
const EMBEDS_PER_MESSAGE = 10;

const clip = (text: string, max: number) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);
const keysOf = (deliveries: Delivery[]) => deliveries.map(({ group }) => group.key);

export function severityOf(level: number) {
  if (level >= 15) return 'critical' as const;
  if (level >= 12) return 'high' as const;
  if (level >= 7) return 'medium' as const;
  return 'low' as const;
}

const COLORS = { critical: 0xb00000, high: 0xe20a0a, medium: 0xf97316, low: 0xe3c200 };
const colorOf = (level: number) => COLORS[severityOf(level)];
const hexOf = (level: number) => `#${colorOf(level).toString(16).padStart(6, '0')}`;

function alertsLink(dashboardUrl: string, group: AlertGroup) {
  if (!dashboardUrl) return undefined;
  const params = new URLSearchParams({ ruleId: group.ruleId, agent: group.agent, from: 'now-24h', to: 'now' });
  return `${dashboardUrl}/alerts?${params}`;
}

function countLine({ group, suppressed }: Delivery) {
  return suppressed ? `${group.count} (+${suppressed} during cooldown)` : String(group.count);
}

/** The same facts for every destination, in plain text. */
/**
 * The shared plain-text block. `withLink` is off for email: a dashboard address in a message that
 * can be forwarded, archived or read outside the network is a link most recipients cannot open
 * anyway. Telegram and syslog keep it -- those stay inside the team.
 */
function textLines(delivery: Delivery, context: SendContext, withLink = true) {
  const { group } = delivery;
  const link = withLink ? alertsLink(context.dashboardUrl, group) : undefined;
  return [
    `${group.description}`,
    `Agent: ${group.agent}`,
    `Rule: ${group.ruleId} · level ${group.level} (${severityOf(group.level)})`,
    `Alerts: ${countLine(delivery)}`,
    group.sourceIps.length ? `Source IPs: ${group.sourceIps.join(', ')}` : '',
    group.techniques.length ? `MITRE ATT&CK: ${group.techniques.join(', ')}` : '',
    group.lastSeen ? `Last seen: ${group.lastSeen}` : '',
    link ? `Dashboard: ${link}` : ''
  ].filter(Boolean);
}

// --- Custom message format ----------------------------------------------------------------------

/** The placeholder values for one alert group; the keys match PLACEHOLDERS in the catalog. */
function templateValues(delivery: Delivery, context: SendContext): Record<string, string> {
  const { group, suppressed } = delivery;
  return {
    'rule.id': group.ruleId,
    'rule.level': String(group.level),
    'rule.description': group.description,
    'rule.groups': group.groups.join(', '),
    'agent.name': group.agent,
    severity: severityOf(group.level),
    count: String(group.count),
    suppressed: String(suppressed),
    srcip: group.sourceIps[0] ?? '',
    srcips: group.sourceIps.join(', '),
    mitre: group.techniques.join(', '),
    first_seen: group.firstSeen ?? '',
    last_seen: group.lastSeen ?? '',
    link: alertsLink(context.dashboardUrl, group) ?? ''
  };
}

/** The connection's own format for one group, or null when it uses the destination's default. */
function custom(connection: Connection, delivery: Delivery, context: SendContext) {
  const template = connection.template?.trim();
  return template ? renderTemplate(template, templateValues(delivery, context)) : null;
}

const usesTemplate = (connection: Connection) => Boolean(connection.template?.trim());

/** A test message says so even when the team's own format does not. */
const testPrefix = (context: SendContext) => (context.test ? '[test] ' : '');

// --- HTTP -------------------------------------------------------------------------------------

type PostResult = { ok: true } | { ok: false; error: string; retryAfterMs?: number };

async function postJson(url: string, body: unknown, headers: Record<string, string> = {}, label = 'The destination'): Promise<PostResult> {
  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS)
    });
    if (response.ok) return { ok: true };
    if (response.status === 429) {
      const retry = Number(response.headers.get('retry-after'));
      const payload = (await response.json().catch(() => ({}))) as { retry_after?: number };
      const seconds = Number.isFinite(retry) && retry > 0 ? retry : Number(payload.retry_after ?? 5);
      return { ok: false, error: `${label} is rate limiting us`, retryAfterMs: Math.ceil(seconds * 1000) };
    }
    if (response.status === 401 || response.status === 403) return { ok: false, error: `${label} rejected the credentials` };
    if (response.status === 404 || response.status === 410) return { ok: false, error: `${label} says that endpoint no longer exists (deleted or wrong URL)` };
    const detail = clip((await response.text().catch(() => '')).replace(/\s+/g, ' ').trim(), 120);
    return { ok: false, error: `${label} returned ${response.status}${detail ? `: ${detail}` : ''}` };
  } catch (error) {
    return { ok: false, error: error instanceof Error && error.name === 'TimeoutError' ? `${label} timed out` : `${label} is unreachable` };
  }
}

/** Sends one message per batch of groups and stops at the first failure. */
async function sendInChunks(deliveries: Delivery[], size: number, post: (chunk: Delivery[], first: boolean) => Promise<PostResult>): Promise<SendOutcome> {
  const sentKeys: string[] = [];
  for (let index = 0; index < deliveries.length; index += size) {
    const chunk = deliveries.slice(index, index + size);
    const result = await post(chunk, index === 0);
    if (!result.ok) return { sentKeys, error: result.error, retryAfterMs: result.retryAfterMs };
    sentKeys.push(...keysOf(chunk));
  }
  return { sentKeys };
}

// --- Discord ------------------------------------------------------------------------------------

export type DiscordResult = { ok: true } | { ok: false; error: string; retryAfterMs?: number };

export async function postDiscord(webhookUrl: string, payload: Record<string, unknown>): Promise<DiscordResult> {
  return postJson(webhookUrl, { username: 'Wazuh SOC', allowed_mentions: { parse: [] }, ...payload }, {}, 'Discord');
}

export function mentionPayload(mention: string) {
  if (!mention) return {};
  if (mention === '@here' || mention === '@everyone') return { content: mention, allowed_mentions: { parse: ['everyone'] } };
  const role = mention.match(/^<@&(\d+)>$/)?.[1];
  return role ? { content: mention, allowed_mentions: { parse: [], roles: [role] } } : {};
}

function discordEmbed(delivery: Delivery, context: SendContext) {
  const { group } = delivery;
  const fields = [
    { name: 'Agent', value: clip(group.agent, 200), inline: true },
    { name: 'Alerts', value: countLine(delivery), inline: true },
    { name: 'Rule', value: `${group.ruleId} · level ${group.level}`, inline: true }
  ];
  if (group.sourceIps.length) fields.push({ name: 'Source IPs', value: clip(group.sourceIps.map((ip) => `\`${ip}\``).join(' '), 1000), inline: false });
  if (group.techniques.length) fields.push({ name: 'MITRE ATT&CK', value: clip(group.techniques.join(', '), 500), inline: false });
  return {
    title: clip(`${context.test ? '✅ ' : '🚨 '}${group.description}`, 250),
    url: alertsLink(context.dashboardUrl, group),
    color: context.test ? 0x22c55e : colorOf(group.level),
    fields,
    timestamp: group.lastSeen ?? new Date().toISOString(),
    footer: { text: 'Wazuh · SOC Dashboard' }
  };
}

// --- Slack --------------------------------------------------------------------------------------

function slackAttachment(delivery: Delivery, context: SendContext) {
  const { group } = delivery;
  const fields = [
    { title: 'Agent', value: clip(group.agent, 200), short: true },
    { title: 'Alerts', value: countLine(delivery), short: true },
    { title: 'Rule', value: `${group.ruleId} · level ${group.level}`, short: true },
    { title: 'Severity', value: severityOf(group.level), short: true }
  ];
  if (group.sourceIps.length) fields.push({ title: 'Source IPs', value: clip(group.sourceIps.join(', '), 500), short: false });
  if (group.techniques.length) fields.push({ title: 'MITRE ATT&CK', value: clip(group.techniques.join(', '), 300), short: false });
  const link = alertsLink(context.dashboardUrl, group);
  return {
    color: context.test ? '#22c55e' : hexOf(group.level),
    title: clip(group.description, 250),
    ...(link ? { title_link: link } : {}),
    fields,
    footer: 'Wazuh · SOC Dashboard',
    ts: Math.floor(Date.parse(group.lastSeen ?? new Date().toISOString()) / 1000)
  };
}

// --- Microsoft Teams ------------------------------------------------------------------------------

function teamsCard(deliveries: Delivery[], context: SendContext) {
  const body: unknown[] = [
    {
      type: 'TextBlock',
      size: 'Medium',
      weight: 'Bolder',
      color: context.test ? 'Good' : 'Attention',
      text: context.test ? 'Test from the Wazuh SOC dashboard' : `${deliveries.length} Wazuh alert group${deliveries.length === 1 ? '' : 's'}`
    }
  ];
  for (const delivery of deliveries) {
    const { group } = delivery;
    const link = alertsLink(context.dashboardUrl, group);
    body.push({ type: 'TextBlock', weight: 'Bolder', wrap: true, text: clip(group.description, 250) });
    body.push({
      type: 'FactSet',
      facts: [
        { title: 'Agent', value: clip(group.agent, 200) },
        { title: 'Rule', value: `${group.ruleId} · level ${group.level} (${severityOf(group.level)})` },
        { title: 'Alerts', value: countLine(delivery) },
        ...(group.sourceIps.length ? [{ title: 'Source IPs', value: clip(group.sourceIps.join(', '), 500) }] : []),
        ...(group.techniques.length ? [{ title: 'MITRE', value: clip(group.techniques.join(', '), 300) }] : []),
        ...(link ? [{ title: 'Dashboard', value: `[Open alerts](${link})` }] : [])
      ]
    });
  }
  return {
    type: 'message',
    attachments: [
      {
        contentType: 'application/vnd.microsoft.card.adaptive',
        content: { type: 'AdaptiveCard', $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', version: '1.4', body }
      }
    ]
  };
}

// --- Telegram ------------------------------------------------------------------------------------

const escapeHtml = (text: string) => text.replace(/[&<>]/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[char] as string);

function telegramText(deliveries: Delivery[], context: SendContext) {
  const header = context.test ? '✅ <b>Test from the Wazuh SOC dashboard</b>' : '🚨 <b>Wazuh alerts</b>';
  const blocks = deliveries.map((delivery) => {
    const [title, ...rest] = textLines(delivery, context);
    return [`<b>${escapeHtml(title)}</b>`, ...rest.map((line) => escapeHtml(line))].join('\n');
  });
  return clip([header, ...blocks].join('\n\n'), 4000);
}

// --- Shuffle and generic webhooks --------------------------------------------------------------

/** Shaped like a Wazuh alert so SOAR playbooks can read the usual fields. */
function alertJson(delivery: Delivery, context: SendContext) {
  const { group, suppressed } = delivery;
  return {
    timestamp: group.lastSeen ?? new Date().toISOString(),
    rule: {
      id: group.ruleId,
      level: group.level,
      description: group.description,
      groups: group.groups,
      ...(group.techniques.length ? { mitre: { id: group.techniques } } : {})
    },
    agent: { name: group.agent },
    ...(group.sourceIps.length ? { data: { srcip: group.sourceIps[0], srcips: group.sourceIps } } : {}),
    soc: {
      alert_count: group.count,
      suppressed,
      first_seen: group.firstSeen,
      last_seen: group.lastSeen,
      severity: severityOf(group.level),
      dashboard_url: alertsLink(context.dashboardUrl, group) ?? null,
      test: Boolean(context.test)
    }
  };
}

/** The body for a JSON destination: the connection's own shape, or the default alert document. */
function jsonBody(connection: Connection, delivery: Delivery, context: SendContext): unknown {
  const rendered = custom(connection, delivery, context);
  if (rendered === null) return alertJson(delivery, context);
  try {
    return JSON.parse(rendered);
  } catch {
    // Saving validates the template, so this only happens if a value brings in a stray quote.
    return alertJson(delivery, context);
  }
}

// --- Syslog ---------------------------------------------------------------------------------------

const SYSLOG_SEVERITY = { critical: 2, high: 3, medium: 4, low: 5 };
const FACILITY = 16; // local0, the facility Wazuh's own syslog output uses.

function syslogLine(connection: Connection, delivery: Delivery, context: SendContext) {
  const format = connection.settings.format || 'json';
  const { group } = delivery;
  const priority = FACILITY * 8 + SYSLOG_SEVERITY[severityOf(group.level)];
  const stamp = new Date().toISOString();
  const host = os.hostname().replace(/\s/g, '-') || 'wazuh-soc';
  if (format === 'cef' && !usesTemplate(connection)) {
    const extensions = [
      `rt=${Date.parse(group.lastSeen ?? stamp)}`,
      `dvchost=${group.agent}`,
      `cnt=${group.count}`,
      group.sourceIps.length ? `src=${group.sourceIps[0]}` : '',
      group.groups.length ? `cs1Label=ruleGroups cs1=${group.groups.join(',')}` : '',
      group.techniques.length ? `cs2Label=mitre cs2=${group.techniques.join(',')}` : ''
    ].filter(Boolean).join(' ');
    const escape = (text: string) => text.replace(/([|\\])/g, '\\$1');
    const body = `CEF:0|Wazuh|SOC Dashboard|1|${group.ruleId}|${escape(clip(group.description, 200))}|${Math.min(10, Math.round(group.level / 1.5))}|${extensions}`;
    return `<${priority}>1 ${stamp} ${host} wazuh-soc - - - ${body}`;
  }
  // A format of their own replaces the message body; the RFC 5424 header stays, so collectors can
  // still read it. Syslog is line based, so any newlines in the template become spaces.
  const rendered = custom(connection, delivery, context);
  const body = rendered !== null
    ? rendered.replace(/\s*\n\s*/g, ' ')
    : format === 'text'
      ? textLines(delivery, context).join(' | ')
      : JSON.stringify(alertJson(delivery, context));
  return `<${priority}>1 ${stamp} ${host} wazuh-soc - - - ${body}`;
}

function sendUdp(host: string, port: number, lines: string[]) {
  return new Promise<void>((resolve, reject) => {
    const socket = dgram.createSocket(net.isIPv6(host) ? 'udp6' : 'udp4');
    let done = false;
    const finish = (error?: Error) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        socket.close();
      } catch {
        // Already closed.
      }
      if (error) reject(error);
      else resolve();
    };
    const timer = setTimeout(() => finish(new Error('timeout')), TIMEOUT_MS);
    socket.on('error', finish);
    let remaining = lines.length;
    for (const line of lines) {
      socket.send(Buffer.from(line, 'utf8'), port, host, (error) => {
        if (error) finish(error);
        else if (--remaining === 0) finish();
      });
    }
  });
}

function sendTcp(host: string, port: number, lines: string[]) {
  return new Promise<void>((resolve, reject) => {
    const socket = net.connect({ host, port, timeout: TIMEOUT_MS });
    let done = false;
    const finish = (error?: Error) => {
      if (done) return;
      done = true;
      socket.destroy();
      if (error) reject(error);
      else resolve();
    };
    socket.on('error', finish);
    socket.on('timeout', () => finish(new Error('timeout')));
    socket.on('connect', () => {
      // RFC 6587 non-transparent framing: one message per line.
      socket.end(`${lines.join('\n')}\n`, () => finish());
    });
  });
}

// --- The senders ------------------------------------------------------------------------------

type Sender = (connection: Connection, deliveries: Delivery[], context: SendContext) => Promise<SendOutcome>;

const SENDERS: Record<string, Sender> = {
  async slack(connection, deliveries, context) {
    // With a template of their own, one message carries one alert group, so the format is exactly
    // what was written. Without one, up to ten groups share a message as Slack attachments.
    if (usesTemplate(connection)) {
      return sendInChunks(deliveries, 1, (chunk) =>
        postJson(connection.settings.hookUrl, { text: clip(`${testPrefix(context)}${custom(connection, chunk[0], context)}`, 3800) }, {}, 'Slack'));
    }
    return sendInChunks(deliveries, EMBEDS_PER_MESSAGE, (chunk) =>
      postJson(
        connection.settings.hookUrl,
        {
          text: context.test
            ? 'Test from the Wazuh SOC dashboard — delivery is working.'
            : `${chunk.length} Wazuh alert group${chunk.length === 1 ? '' : 's'}`,
          attachments: chunk.map((delivery) => slackAttachment(delivery, context))
        },
        {},
        'Slack'
      ));
  },

  async discord(connection, deliveries, context) {
    const mention = connection.settings.mention ?? '';
    if (usesTemplate(connection)) {
      return sendInChunks(deliveries, 1, (chunk, first) =>
        postDiscord(connection.settings.hookUrl, {
          ...(first ? mentionPayload(mention) : {}),
          content: clip(`${testPrefix(context)}${custom(connection, chunk[0], context)}`, 1900)
        }));
    }
    return sendInChunks(deliveries, EMBEDS_PER_MESSAGE, (chunk, first) =>
      postDiscord(connection.settings.hookUrl, {
        ...(first ? mentionPayload(mention) : {}),
        embeds: chunk.map((delivery) => discordEmbed(delivery, context))
      }));
  },

  async teams(connection, deliveries, context) {
    if (usesTemplate(connection)) {
      return sendInChunks(deliveries, 1, (chunk) =>
        postJson(
          connection.settings.hookUrl,
          {
            type: 'message',
            attachments: [{
              contentType: 'application/vnd.microsoft.card.adaptive',
              content: {
                type: 'AdaptiveCard',
                $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
                version: '1.4',
                body: [{ type: 'TextBlock', wrap: true, text: clip(`${testPrefix(context)}${custom(connection, chunk[0], context)}`, 3500) }]
              }
            }]
          },
          {},
          'Teams'
        ));
    }
    return sendInChunks(deliveries, 5, (chunk) => postJson(connection.settings.hookUrl, teamsCard(chunk, context), {}, 'Teams'));
  },

  async telegram(connection, deliveries, context) {
    const url = `https://api.telegram.org/bot${connection.settings.botToken}/sendMessage`;
    const send = (text: string) =>
      postJson(url, { chat_id: connection.settings.chatId, text, parse_mode: 'HTML', disable_web_page_preview: true }, {}, 'Telegram');
    if (usesTemplate(connection)) {
      return sendInChunks(deliveries, 1, (chunk) => send(clip(`${testPrefix(context)}${escapeHtml(custom(connection, chunk[0], context) ?? '')}`, 4000)));
    }
    return sendInChunks(deliveries, 5, (chunk) => send(telegramText(chunk, context)));
  },

  async pagerduty(connection, deliveries, context) {
    // Events API v2: one incident per rule and agent, de-duplicated on that pair. The payload is
    // fixed by PagerDuty, so this destination takes no custom format.
    return sendInChunks(deliveries, 1, (chunk) => {
      const { group } = chunk[0];
      return postJson(
        'https://events.pagerduty.com/v2/enqueue',
        {
          routing_key: connection.settings.routingKey,
          event_action: 'trigger',
          dedup_key: `wazuh-${group.ruleId}-${group.agent}`,
          client: connection.name || 'Wazuh SOC Dashboard',
          ...(alertsLink(context.dashboardUrl, group) ? { client_url: alertsLink(context.dashboardUrl, group) } : {}),
          payload: {
            summary: clip(`${testPrefix(context)}${group.description} — ${group.agent}`, 1024),
            severity: severityOf(group.level) === 'medium' ? 'warning' : severityOf(group.level) === 'low' ? 'info' : severityOf(group.level),
            source: group.agent,
            component: `rule ${group.ruleId}`,
            group: group.groups[0] ?? 'wazuh',
            class: group.techniques[0] ?? 'alert',
            timestamp: group.lastSeen ?? new Date().toISOString(),
            custom_details: { rule_level: group.level, alert_count: group.count, source_ips: group.sourceIps, mitre: group.techniques, rule_groups: group.groups }
          }
        },
        {},
        'PagerDuty'
      );
    });
  },

  async shuffle(connection, deliveries, context) {
    return sendInChunks(deliveries, 1, (chunk) =>
      postJson(connection.settings.hookUrl, jsonBody(connection, chunk[0], context), {}, 'Shuffle'));
  },

  async webhook(connection, deliveries, context) {
    const headers: Record<string, string> = connection.settings.authHeader ? { Authorization: connection.settings.authHeader } : {};
    // A body of their own is sent one alert group at a time, so the shape stays exactly as written.
    if (usesTemplate(connection)) {
      return sendInChunks(deliveries, 1, (chunk) => postJson(connection.settings.url, jsonBody(connection, chunk[0], context), headers, 'The endpoint'));
    }
    return sendInChunks(deliveries, EMBEDS_PER_MESSAGE, (chunk) =>
      postJson(
        connection.settings.url,
        { source: 'wazuh-soc-dashboard', sent_at: new Date().toISOString(), test: Boolean(context.test), alerts: chunk.map((delivery) => alertJson(delivery, context)) },
        headers,
        'The endpoint'
      ));
  },

  async email(connection, deliveries, context) {
    const to = (connection.settings.to ?? '').split(/[\s,;]+/).filter(Boolean);
    const cc = (connection.settings.cc ?? '').split(/[\s,;]+/).filter(Boolean);
    if (!to.length) return { sentKeys: [], error: 'No recipients are set' };
    const top = deliveries[0]?.group;
    const subject = context.test
      ? `[Wazuh SOC] Test — ${connection.name}`
      : deliveries.length === 1 && top
        ? `[Wazuh SOC] Level ${top.level} · ${clip(top.description, 120)} · ${top.agent}`
        : `[Wazuh SOC] ${deliveries.length} alert groups, up to level ${Math.max(...deliveries.map(({ group }) => group.level))}`;
    const body = usesTemplate(connection)
      ? deliveries.map((delivery) => custom(connection, delivery, context)).join('\n\n')
      : [
          context.test ? 'This is a test message from the Wazuh SOC dashboard. Alert emails will look like this.' : 'Wazuh alerts, grouped by rule and agent.',
          '',
          ...deliveries.flatMap((delivery) => [...textLines(delivery, context, false), '']),
          'Sent by the Wazuh SOC dashboard.'
        ].join('\n');
    const result = await sendMail({ to, cc, subject, text: body });
    return result.ok ? { sentKeys: keysOf(deliveries) } : { sentKeys: [], error: result.error };
  },

  async syslog(connection, deliveries, context) {
    const host = connection.settings.host;
    const port = Number(connection.settings.port || 514);
    const lines = deliveries.map((delivery) => syslogLine(connection, delivery, context));
    try {
      await (connection.settings.protocol === 'tcp' ? sendTcp(host, port, lines) : sendUdp(host, port, lines));
      return { sentKeys: keysOf(deliveries) };
    } catch (error) {
      const reason = error instanceof Error && error.message === 'timeout'
        ? `${host}:${port} did not answer in time`
        : `Could not reach ${host}:${port} over ${connection.settings.protocol === 'tcp' ? 'TCP' : 'UDP'}`;
      return { sentKeys: [], error: reason };
    }
  }
};

export async function deliver(connection: Connection, deliveries: Delivery[], context: SendContext): Promise<SendOutcome> {
  const sender = SENDERS[connection.type];
  if (!sender) return { sentKeys: [], error: 'This integration cannot send yet' };
  if (!deliveries.length) return { sentKeys: [] };
  try {
    return await sender(connection, deliveries, context);
  } catch (error) {
    console.error(`Connection ${connection.type}/${connection.id} failed`, error);
    return { sentKeys: [], error: 'The integration failed unexpectedly; see the server log' };
  }
}
