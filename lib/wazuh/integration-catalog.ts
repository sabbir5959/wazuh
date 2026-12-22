// The places Wazuh can forward alerts to, and what each one needs to be set up.
//
// This mirrors how a Wazuh manager is configured in `ossec.conf`: `slack`, `pagerduty` and
// `shuffle` are the integrations the `wazuh-integratord` daemon ships with, the `custom-*` ones are
// the community integration scripts Wazuh documents, and Email and Syslog are the manager's own
// alert outputs. The same names are shown on each card so a setting here can be matched to the
// manager's configuration file.
//
// Client-safe: no Node imports. The page, the validator and the senders all read this list.

export const INTEGRATION_KINDS = {
  official: { label: 'Built-in', hint: 'Shipped with wazuh-integratord' },
  custom: { label: 'Custom', hint: 'Community integration script' },
  output: { label: 'Alert output', hint: "The manager's own alert output" }
} as const;

export type IntegrationKind = keyof typeof INTEGRATION_KINDS;

export type IntegrationField = {
  key: string;
  label: string;
  /** `secret` values are stored but never sent back to the browser in full. */
  kind: 'secret' | 'text' | 'select';
  required?: boolean;
  placeholder?: string;
  hint?: string;
  options?: Array<{ value: string; label: string }>;
  /** Source of a RegExp the value must match. Shared with the browser, so keep it simple. */
  pattern?: string;
  /** What to say when `pattern` does not match. */
  patternHint?: string;
  /** How the saved value is masked in the UI: a URL keeps its host, a key keeps its last characters. */
  mask?: 'url' | 'key';
};

export type IntegrationDef = {
  id: string;
  name: string;
  kind: IntegrationKind;
  /** The name this integration has in ossec.conf. */
  configName: string;
  /** Which ossec.conf block it belongs to, used for the configuration snippet. */
  block: 'integration' | 'global' | 'syslog_output';
  summary: string;
  docs: string;
  icon: 'slack' | 'pagerduty' | 'shuffle' | 'discord' | 'teams' | 'telegram' | 'webhook' | 'email' | 'syslog';
  tone: 'brand' | 'blue' | 'sky' | 'red' | 'yellow' | 'slate';
  fields: IntegrationField[];
  /**
   * What a custom message template may produce for this destination:
   * `text` a plain message body, `json` a request body, `none` the payload is fixed by the API.
   */
  template: 'text' | 'json' | 'none';
  defaults?: Record<string, string>;
  /** Shown instead of the fields when the server is missing something (e.g. SMTP). */
  requiresServer?: 'smtp';
};

const HTTPS_URL = { pattern: '^https://[^\\s]+$', patternHint: 'Must be an https:// URL' };
// Self-hosted destinations are often reached over plain HTTP inside the network.
const ANY_URL = { pattern: '^https?://[^\\s]+$', patternHint: 'Must be an http:// or https:// URL' };

export const INTEGRATIONS: IntegrationDef[] = [
  {
    id: 'slack',
    template: 'text',
    name: 'Slack',
    kind: 'official',
    configName: 'slack',
    block: 'integration',
    icon: 'slack',
    tone: 'brand',
    summary: 'Posts each alert group to a Slack channel as a coloured attachment.',
    docs: 'https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html#slack',
    fields: [
      {
        key: 'hookUrl',
        label: 'Webhook URL',
        kind: 'secret',
        required: true,
        mask: 'url',
        placeholder: 'https://hooks.slack.com/services/T0000/B0000/XXXXXXXX',
        pattern: '^https://hooks\\.slack\\.com/(services|workflows)/[A-Za-z0-9/_-]{10,}$',
        patternHint: 'Should look like https://hooks.slack.com/services/T0000/B0000/XXXX',
        hint: 'Slack → your app → Incoming Webhooks → Add New Webhook to Workspace. Same value as <hook_url> in ossec.conf.'
      }
    ]
  },
  {
    id: 'pagerduty',
    template: 'none',
    name: 'PagerDuty',
    kind: 'official',
    configName: 'pagerduty',
    block: 'integration',
    icon: 'pagerduty',
    tone: 'red',
    summary: 'Raises an on-call incident per rule and agent through the Events API v2.',
    docs: 'https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html#pagerduty',
    fields: [
      {
        key: 'routingKey',
        label: 'Integration key',
        kind: 'secret',
        required: true,
        mask: 'key',
        placeholder: 'R0ABCDEFGHIJKLMNOPQRSTUVWXYZ1234',
        pattern: '^[A-Za-z0-9_-]{20,64}$',
        patternHint: 'The 32-character integration key from the PagerDuty service',
        hint: 'PagerDuty → Service → Integrations → Events API v2. Same value as <api_key> in ossec.conf.'
      }
    ]
  },
  {
    id: 'shuffle',
    template: 'json',
    name: 'Shuffle',
    kind: 'official',
    configName: 'shuffle',
    block: 'integration',
    icon: 'shuffle',
    tone: 'sky',
    summary: 'Sends the alert as JSON to a Shuffle webhook trigger, for SOAR playbooks.',
    docs: 'https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html#shuffle',
    fields: [
      {
        key: 'hookUrl',
        label: 'Webhook URI',
        kind: 'secret',
        required: true,
        mask: 'url',
        placeholder: 'https://shuffler.io/api/v1/hooks/webhook_00000000-0000-0000-0000-000000000000',
        ...ANY_URL,
        hint: 'Shuffle → Triggers → Webhook → copy the Webhook URI. Same value as <hook_url> in ossec.conf.'
      }
    ]
  },
  {
    id: 'discord',
    template: 'text',
    name: 'Discord',
    kind: 'custom',
    configName: 'custom-discord',
    block: 'integration',
    icon: 'discord',
    tone: 'blue',
    summary: 'Posts an embed per rule and agent to a Discord channel webhook.',
    docs: 'https://wazuh.com/blog/how-to-integrate-wazuh-with-discord/',
    fields: [
      {
        key: 'hookUrl',
        label: 'Webhook URL',
        kind: 'secret',
        required: true,
        mask: 'url',
        placeholder: 'https://discord.com/api/webhooks/000000000/XXXXXXXX',
        pattern: '^https://(?:(?:ptb|canary)\\.)?discord(?:app)?\\.com/api/webhooks/\\d{5,30}/[A-Za-z0-9_-]{20,120}$',
        patternHint: 'Should look like https://discord.com/api/webhooks/123…/abc…',
        hint: 'Discord → Edit Channel → Integrations → Webhooks → New Webhook → Copy Webhook URL.'
      },
      {
        key: 'mention',
        label: 'Ping',
        kind: 'text',
        placeholder: '@here, or a role ID',
        pattern: '^(@here|@everyone|<@&\\d{5,30}>|\\d{5,30})$',
        patternHint: 'Use @here, @everyone, or a Discord role ID',
        hint: 'Role ID: Server Settings → Roles → right-click the role → Copy Role ID.'
      }
    ]
  },
  {
    id: 'teams',
    template: 'text',
    name: 'Microsoft Teams',
    kind: 'custom',
    configName: 'custom-teams',
    block: 'integration',
    icon: 'teams',
    tone: 'blue',
    summary: 'Posts an adaptive card to a Teams channel through a Workflows webhook.',
    docs: 'https://wazuh.com/blog/how-to-integrate-wazuh-with-microsoft-teams/',
    fields: [
      {
        key: 'hookUrl',
        label: 'Workflow URL',
        kind: 'secret',
        required: true,
        mask: 'url',
        placeholder: 'https://prod-00.westus.logic.azure.com:443/workflows/…',
        ...HTTPS_URL,
        hint: 'Teams → channel → Workflows → "Post to a channel when a webhook request is received" → copy the URL. Office 365 connector URLs still work.'
      }
    ]
  },
  {
    id: 'telegram',
    template: 'text',
    name: 'Telegram',
    kind: 'custom',
    configName: 'custom-telegram',
    block: 'integration',
    icon: 'telegram',
    tone: 'sky',
    summary: 'Sends a message to a Telegram chat or group through a bot.',
    docs: 'https://wazuh.com/blog/how-to-integrate-external-software-using-integrator/',
    fields: [
      {
        key: 'botToken',
        label: 'Bot token',
        kind: 'secret',
        required: true,
        mask: 'key',
        placeholder: '123456789:AAEXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX',
        pattern: '^\\d{6,12}:[A-Za-z0-9_-]{30,50}$',
        patternHint: 'The token BotFather gives you, like 123456789:AAE…',
        hint: 'Talk to @BotFather in Telegram → /newbot → copy the token.'
      },
      {
        key: 'chatId',
        label: 'Chat ID',
        kind: 'text',
        required: true,
        placeholder: '-1001234567890',
        pattern: '^-?\\d{5,20}$',
        patternHint: 'A numeric chat ID; group IDs start with -100',
        hint: 'Add the bot to the chat, then read the ID from https://api.telegram.org/bot<token>/getUpdates.'
      }
    ]
  },
  {
    id: 'webhook',
    template: 'json',
    name: 'Webhook',
    kind: 'custom',
    configName: 'custom-webhook',
    block: 'integration',
    icon: 'webhook',
    tone: 'slate',
    summary: 'POSTs the alerts as JSON to any endpoint: another SIEM, a SOAR, or your own service.',
    docs: 'https://documentation.wazuh.com/current/user-manual/manager/manual-integration.html',
    fields: [
      {
        key: 'url',
        label: 'Endpoint URL',
        kind: 'secret',
        required: true,
        mask: 'url',
        placeholder: 'https://soar.example.com/hooks/wazuh',
        ...ANY_URL,
        hint: 'The body is {"source":"wazuh","alerts":[…]} with one entry per rule and agent. Use https:// unless the endpoint is on your own network.'
      },
      {
        key: 'authHeader',
        label: 'Authorization header',
        kind: 'secret',
        mask: 'key',
        placeholder: 'Bearer eyJhbGciOi…',
        hint: 'Sent as the Authorization header. Leave empty if the endpoint needs no authentication.'
      }
    ]
  },
  {
    id: 'email',
    template: 'text',
    name: 'Email',
    kind: 'output',
    configName: 'email_notification',
    block: 'global',
    icon: 'email',
    tone: 'yellow',
    summary: 'Emails the alerts to an address or a distribution list over SMTP.',
    docs: 'https://documentation.wazuh.com/current/user-manual/manager/alert-management.html#email-alerts',
    requiresServer: 'smtp',
    fields: [
      {
        key: 'to',
        label: 'Send to',
        kind: 'text',
        required: true,
        placeholder: 'soc@example.com, oncall@example.com',
        pattern: '^[^@\\s,]+@[^@\\s,]+\\.[^@\\s,]+(\\s*,\\s*[^@\\s,]+@[^@\\s,]+\\.[^@\\s,]+)*$',
        patternHint: 'One or more email addresses, separated by commas',
        hint: 'Matches <email_to> in ossec.conf. The mail server itself is set on the dashboard host (SMTP_HOST).'
      },
      {
        key: 'cc',
        label: 'Copy to',
        kind: 'text',
        placeholder: 'manager@example.com',
        pattern: '^[^@\\s,]+@[^@\\s,]+\\.[^@\\s,]+(\\s*,\\s*[^@\\s,]+@[^@\\s,]+\\.[^@\\s,]+)*$',
        patternHint: 'One or more email addresses, separated by commas'
      }
    ]
  },
  {
    id: 'syslog',
    template: 'text',
    name: 'Syslog',
    kind: 'output',
    configName: 'syslog_output',
    block: 'syslog_output',
    icon: 'syslog',
    tone: 'slate',
    summary: 'Forwards the alerts to a syslog collector, log server or upstream SIEM.',
    docs: 'https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/syslog-output.html',
    fields: [
      { key: 'host', label: 'Server', kind: 'text', required: true, placeholder: '10.0.0.25', pattern: '^[A-Za-z0-9._:-]{1,253}$', patternHint: 'A hostname or IP address', hint: 'Matches <server> in the <syslog_output> block.' },
      { key: 'port', label: 'Port', kind: 'text', required: true, placeholder: '514', pattern: '^\\d{1,5}$', patternHint: 'A port number' },
      { key: 'protocol', label: 'Protocol', kind: 'select', options: [{ value: 'udp', label: 'UDP' }, { value: 'tcp', label: 'TCP' }] },
      {
        key: 'format',
        label: 'Message format',
        kind: 'select',
        options: [
          { value: 'json', label: 'RFC 5424 with a JSON payload' },
          { value: 'text', label: 'RFC 5424, plain text' },
          { value: 'cef', label: 'CEF (ArcSight and compatible)' }
        ]
      }
    ],
    defaults: { port: '514', protocol: 'udp', format: 'json' }
  }
];

export const findIntegration = (id: string) => INTEGRATIONS.find((item) => item.id === id);

// --- Alert filters (the same ones a Wazuh integration block takes) ------------------------------

/** Wazuh rule levels, grouped the way the Wazuh documentation describes them. */
export const LEVEL_OPTIONS = [
  { value: 3, label: 'Level 3+ — low and above' },
  { value: 5, label: 'Level 5+ — user errors and above' },
  { value: 7, label: 'Level 7+ — policy matches and above' },
  { value: 10, label: 'Level 10+ — repeated errors and above' },
  { value: 12, label: 'Level 12+ — high importance' },
  { value: 14, label: 'Level 14+ — attack patterns' },
  { value: 15, label: 'Level 15 — severe attacks only' }
];

export const COOLDOWN_OPTIONS = [5, 15, 30, 60, 120, 240];
export const MIN_LEVEL = 3;
export const MAX_LEVEL = 15;
/** Levels the 24-hour volume estimate is worked out for. */
export const ESTIMATE_LEVELS = [3, 7, 10, 12, 14, 15];

export type IntegrationFilters = {
  /** Only alerts at this level or above, like <level> in ossec.conf. */
  minLevel: number;
  /** Only these rule IDs, like <rule_id>. */
  ruleIds: string[];
  /** Only rules in these groups, like <group>. */
  groups: string[];
  /** Never send these rule IDs, whatever the conditions above say. */
  mutedRules: string[];
  /** Send the same rule and agent again at most this often. */
  cooldownMinutes: number;
};

/**
 * One destination that alerts are sent to: a single Slack channel, one of three Discord channels,
 * a syslog collector. A type can have as many connections as the team needs, each with its own
 * credentials, conditions and message format.
 */
export type Connection = IntegrationFilters & {
  /** Stable id, generated when the connection is created. */
  id: string;
  /** Which integration from INTEGRATIONS this is, e.g. `discord`. */
  type: string;
  /** What the team calls it, e.g. "SOC war room". */
  name: string;
  enabled: boolean;
  /** Field values by key, secrets included. */
  settings: Record<string, string>;
  /** Custom message format; empty means the destination's own default layout. */
  template: string;
  createdAt: string;
  updatedAt: string | null;
  updatedBy: string | null;
};

/** What the browser is given: the same thing, with every secret replaced by a mask. */
export type PublicConnection = Omit<Connection, 'settings'> & {
  settings: Record<string, string>;
  secrets: Record<string, { configured: boolean; masked: string }>;
  /** Everything required is filled in, so delivery can be turned on. */
  ready: boolean;
  /** Why it cannot be turned on yet, if anything. */
  blockedBy: string | null;
};

export const MAX_CONNECTIONS = 40;
export const MAX_NAME_LENGTH = 60;

/** A connection as it starts out, before anything has been filled in. */
export function newConnection(def: IntegrationDef, id: string): Connection {
  return {
    id,
    type: def.id,
    name: def.name,
    enabled: false,
    settings: { ...def.defaults },
    // The rule IDs and groups decide what is sent, so the level starts at the bottom: raising it
    // is an extra cut by severity, not the thing that picks the alerts.
    minLevel: MIN_LEVEL,
    ruleIds: [],
    groups: [],
    mutedRules: [],
    cooldownMinutes: 30,
    template: '',
    createdAt: new Date().toISOString(),
    updatedAt: null,
    updatedBy: null
  };
}

/**
 * A connection only sends what it was explicitly asked for: with no rule IDs and no rule groups
 * it matches nothing, so a new connection cannot quietly start forwarding everything.
 */
export function hasConditions(connection: Pick<Connection, 'ruleIds' | 'groups'>) {
  return connection.ruleIds.length > 0 || connection.groups.length > 0;
}

// --- Message templates --------------------------------------------------------------------------

/** The values a template may use. Kept as plain strings so the browser can preview a template. */
export const PLACEHOLDERS: Array<{ key: string; description: string }> = [
  { key: 'rule.id', description: 'Wazuh rule ID, e.g. 5710' },
  { key: 'rule.level', description: 'Rule level, 0–15' },
  { key: 'rule.description', description: 'What the rule says happened' },
  { key: 'rule.groups', description: "The rule's groups, comma separated" },
  { key: 'agent.name', description: 'Agent the alerts came from' },
  { key: 'severity', description: 'low, medium, high or critical' },
  { key: 'count', description: 'How many alerts are in this group' },
  { key: 'suppressed', description: 'Alerts held back by the cooldown' },
  { key: 'srcip', description: 'First source IP, if the alert has one' },
  { key: 'srcips', description: 'Every source IP, comma separated' },
  { key: 'mitre', description: 'MITRE ATT&CK techniques, comma separated' },
  { key: 'first_seen', description: 'When the first alert in the group arrived' },
  { key: 'last_seen', description: 'When the last one arrived' },
  { key: 'link', description: "Link to this rule and agent on this dashboard" }
];

const PLACEHOLDER_KEYS = new Set(PLACEHOLDERS.map((item) => item.key));
const PLACEHOLDER_PATTERN = /\{\{\s*([a-z_.]+)\s*\}\}/gi;
export const MAX_TEMPLATE_LENGTH = 4000;

/** Fills a template in. Unknown placeholders are left alone; `validateTemplate` rejects them first. */
export function renderTemplate(template: string, values: Record<string, string>) {
  return template.replace(PLACEHOLDER_PATTERN, (whole, key: string) => {
    const value = values[key.trim().toLowerCase()];
    return value === undefined ? whole : value;
  });
}

/** Sample values, for the preview beside the template box. */
export function sampleValues(): Record<string, string> {
  const now = new Date().toISOString();
  return {
    'rule.id': '5710',
    'rule.level': '12',
    'rule.description': 'sshd: Attempt to login using a non-existent user',
    'rule.groups': 'authentication_failed, sshd, syslog',
    'agent.name': 'web-01',
    severity: 'high',
    count: '37',
    suppressed: '0',
    srcip: '203.0.113.10',
    srcips: '203.0.113.10, 198.51.100.4',
    mitre: 'T1110',
    first_seen: now,
    last_seen: now,
    link: 'https://soc.example.com/alerts?ruleId=5710&agent=web-01'
  };
}

/** What is wrong with a template, or null when it is fine. Used on the server and in the browser. */
export function validateTemplate(template: string, kind: IntegrationDef['template']): string | null {
  const text = template.trim();
  if (!text) return null;
  if (kind === 'none') return 'This destination does not take a custom format';
  if (text.length > MAX_TEMPLATE_LENGTH) return `Keep the template under ${MAX_TEMPLATE_LENGTH} characters`;
  const unknown = [...text.matchAll(PLACEHOLDER_PATTERN)]
    .map((match) => match[1].trim().toLowerCase())
    .filter((key) => !PLACEHOLDER_KEYS.has(key));
  if (unknown.length) return `Unknown placeholder {{${unknown[0]}}}`;
  if (kind === 'json') {
    try {
      // Rendered with sample values first, so {{count}} in a number position still parses.
      JSON.parse(renderTemplate(text, sampleValues()));
    } catch {
      return 'This is not valid JSON once the placeholders are filled in';
    }
  }
  return null;
}

// --- The matching ossec.conf block, shown so the manager can be set up the same way --------------

export function configSnippet(def: IntegrationDef, config: IntegrationFilters & { settings: Record<string, string> }) {
  const filters = [
    `  <level>${config.minLevel}</level>`,
    config.ruleIds.length ? `  <rule_id>${config.ruleIds.join(',')}</rule_id>` : '',
    config.groups.length ? `  <group>${config.groups.join(',')}</group>` : '',
    // This dashboard treats rule IDs and groups as two ways of choosing alerts, so an alert in
    // either is sent. The manager requires an alert to match both, so the block below is narrower.
    config.ruleIds.length && config.groups.length ? '  <!-- the manager requires both to match -->' : '',
    '  <alert_format>json</alert_format>'
  ].filter(Boolean);

  if (def.block === 'syslog_output') {
    return [
      '<syslog_output>',
      `  <server>${config.settings.host || '10.0.0.25'}</server>`,
      `  <port>${config.settings.port || '514'}</port>`,
      `  <protocol>${config.settings.protocol || 'udp'}</protocol>`,
      `  <level>${config.minLevel}</level>`,
      `  <format>${config.settings.format === 'cef' ? 'cef' : config.settings.format === 'text' ? 'default' : 'json'}</format>`,
      '</syslog_output>'
    ].join('\n');
  }

  if (def.block === 'global') {
    return [
      '<global>',
      '  <email_notification>yes</email_notification>',
      `  <email_to>${config.settings.to || 'soc@example.com'}</email_to>`,
      '  <smtp_server>smtp.example.com</smtp_server>',
      '  <email_from>wazuh@example.com</email_from>',
      `  <email_alert_level>${config.minLevel}</email_alert_level>`,
      '</global>'
    ].join('\n');
  }

  const credential = def.id === 'pagerduty' ? '  <api_key>…</api_key>' : '  <hook_url>…</hook_url>';
  return ['<integration>', `  <name>${def.configName}</name>`, credential, ...filters, '</integration>'].join('\n');
}
