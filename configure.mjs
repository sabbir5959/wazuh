// Set up what lives inside the dashboard rather than in a file: who gets the report email, when
// the schedule runs, and which Discord channel alerts are pushed to. These are stored in the data
// directory, so a new machine starts with all of them switched off — this is the script that
// turns them back on without clicking through the pages.
//
//   node configure.mjs                       # ask for everything, one question at a time
//   node configure.mjs --discord "https://discord.com/api/webhooks/…" \
//       --groups attack,authentication_failed --level 12 --test
//   node configure.mjs --schedule daily:8    # or weekly:9:1 (Monday), or off
//   node configure.mjs --url http://host:3000
//
// With --discord or --schedule nothing is asked except the password, which can also come from
// DASHBOARD_PASSWORD. A channel also needs to be told what to send — --groups and/or --rules —
// before it can be turned on. Other flags: --level 3-15, --cooldown 5/15/30/60/120/240, --name,
// --off, --test, --user.
//
// It signs in to the running dashboard as a dashboard user and uses the same APIs the pages use,
// so every value is validated the same way and every change lands in the audit trail under that
// user's name. Nothing is written to .env.local here; SMTP server and password stay there, and
// check-mail.mjs is what tests them.

import readline from 'node:readline/promises';
import { stdin, stdout } from 'node:process';

const args = process.argv.slice(2);
const flag = (name, fallback = null) => {
  const index = args.indexOf(`--${name}`);
  return index === -1 ? fallback : (args[index + 1] ?? '');
};
const has = (name) => args.includes(`--${name}`);

const base = (flag('url') ?? '').startsWith('http') ? flag('url').replace(/\/$/, '') : 'http://127.0.0.1:3000';

// Given --discord (and optionally --schedule), nothing is asked: the values on the command line
// are applied and the script exits. Without them it walks through every setting one question at a
// time. The password is the one thing it always asks for, unless DASHBOARD_PASSWORD is set.
const direct = {
  discord: flag('discord'),
  level: Number(flag('level', '12')),
  cooldown: Number(flag('cooldown', '15')),
  name: flag('name', 'SOC alerts'),
  /** A connection only sends what it is asked for, so one of these is required to turn it on. */
  groups: flag('groups'),
  rules: flag('rules'),
  off: has('off'),
  test: has('test'),
  /** --schedule daily:8 , --schedule weekly:9:1 , --schedule off */
  schedule: flag('schedule')
};
const unattended = direct.discord !== null || direct.schedule !== null;

const green = (text) => `\u001b[32m${text}\u001b[0m`;
const red = (text) => `\u001b[31m${text}\u001b[0m`;
const amber = (text) => `\u001b[33m${text}\u001b[0m`;
const head = (text) => console.log(`\n\u001b[1;36m==> ${text}\u001b[0m`);
const ok = (text) => console.log(`  ${green('ok')}   ${text}`);
const bad = (text) => console.log(`  ${red('no')}   ${text}`);
const warn = (text) => console.log(`  ${amber('!')}    ${text}`);

// Questions are answered from a queue of lines rather than one await at a time: readline reaches
// the end of a piped answer file long before the last question is asked, and asking a closed
// interface throws. This way the script works typed in or piped in.
const rl = readline.createInterface({ input: stdin, output: stdout, terminal: Boolean(stdin.isTTY) });
const buffered = [];
const waiting = [];
let ended = false;
rl.on('line', (line) => {
  const next = waiting.shift();
  if (next) next(line);
  else buffered.push(line);
});
rl.on('close', () => {
  ended = true;
  while (waiting.length) waiting.shift()(null);
});
const nextLine = () =>
  buffered.length ? Promise.resolve(buffered.shift())
  : ended ? Promise.resolve(null)
  : new Promise((resolve) => waiting.push(resolve));

const ask = async (question, fallback = '') => {
  stdout.write(fallback ? `${question} [${fallback}]: ` : `${question}: `);
  const line = await nextLine();
  if (line === null) {
    stdout.write('\n');
    return fallback;
  }
  return line.trim() || fallback;
};
const askYes = async (question, fallback = true) => {
  const answer = (await ask(`${question} (y/n)`, fallback ? 'y' : 'n')).toLowerCase();
  return answer.startsWith('y');
};
/** Reads a password without echoing it: readline's own redraw is swallowed while it is typed. */
const askSecret = async (question) => {
  stdout.write(`${question}: `);
  const original = rl._writeToOutput?.bind(rl);
  rl._writeToOutput = () => {};
  const line = await nextLine();
  rl._writeToOutput = original ?? ((text) => rl.output?.write(text));
  stdout.write('\n');
  return (line ?? '').trim();
};

/** 'a, b;c' -> ['a','b','c'] */
const list = (value) => (value ?? '').split(/[\s,;]+/).map((item) => item.trim()).filter(Boolean);

let cookie = '';
async function call(path, { method = 'GET', body } = {}) {
  const response = await fetch(`${base}${path}`, {
    method,
    headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), ...(cookie ? { cookie } : {}) },
    body: body ? JSON.stringify(body) : undefined,
    redirect: 'manual'
  });
  const setCookie = response.headers.getSetCookie?.() ?? [];
  const session = setCookie.find((item) => item.startsWith('soc_session='));
  if (session) cookie = session.split(';')[0];
  const payload = await response.json().catch(() => null);
  return { status: response.status, payload };
}

// --- Sign in ---------------------------------------------------------------------------------------

head(`Signing in to ${base}`);
try {
  await fetch(`${base}/login`, { redirect: 'manual' });
} catch {
  bad(`${base} is not answering. Is the dashboard running? (launchctl print gui/$(id -u)/com.paynext.wazuh)`);
  process.exit(1);
}

const username = flag('user') ?? (unattended ? 'admin' : await ask('Dashboard username', 'admin'));
const password = process.env.DASHBOARD_PASSWORD?.trim() || (await askSecret(`Password for ${username}`));
const login = await call('/api/auth/login', { method: 'POST', body: { username, password } });
if (login.status !== 200 || !cookie) {
  bad(login.payload?.message ?? `sign-in failed (HTTP ${login.status})`);
  process.exit(1);
}
if (login.payload?.mustChangePassword) {
  bad('this account still has its one-time password. Sign in with a browser and choose a new one first.');
  process.exit(1);
}
ok(`signed in as ${username}`);

// --- One-shot mode ----------------------------------------------------------------------------------

if (unattended) {
  if (direct.schedule !== null) {
    head('Scheduled report');
    const value = (direct.schedule || '').trim().toLowerCase();
    if (value === 'off') {
      const current = (await call('/api/reports/schedule')).payload?.schedule ?? {};
      const saved = await call('/api/reports/schedule', {
        method: 'PUT',
        body: { enabled: false, frequency: current.frequency ?? 'daily', hour: current.hour ?? 9, weekday: current.weekday ?? 0 }
      });
      saved.status === 200 ? ok('schedule turned off') : bad(saved.payload?.message ?? `HTTP ${saved.status}`);
    } else {
      const [frequency, hour, weekday] = value.split(':');
      const saved = await call('/api/reports/schedule', {
        method: 'PUT',
        body: { enabled: true, frequency: frequency || 'daily', hour: Number(hour ?? 9), weekday: Number(weekday ?? 0) }
      });
      saved.status === 200
        ? ok(`${frequency || 'daily'} at ${Number(hour ?? 9)}:00`)
        : bad(saved.payload?.message ?? `HTTP ${saved.status}`);
    }
  }

  if (direct.discord !== null) {
    head('Discord');
    const existing = ((await call('/api/notifications')).payload?.connections ?? []).find((item) => item.type === 'discord');
    if (!direct.discord && !existing) {
      bad('give the webhook URL:  node configure.mjs --discord "https://discord.com/api/webhooks/…"');
      process.exit(1);
    }
    const body = {
      ...(existing ? { id: existing.id } : {}),
      type: 'discord',
      name: direct.name,
      enabled: !direct.off,
      minLevel: direct.level,
      cooldownMinutes: direct.cooldown,
      // An empty URL keeps the one already saved, which is what --level on its own should do.
      settings: direct.discord ? { hookUrl: direct.discord } : {},
      ruleIds: direct.rules === null ? (existing?.ruleIds ?? []) : list(direct.rules),
      groups: direct.groups === null ? (existing?.groups ?? []) : list(direct.groups),
      mutedRules: existing?.mutedRules ?? [],
      template: existing?.template ?? ''
    };
    const saved = await call('/api/notifications', { method: existing ? 'PUT' : 'POST', body });
    if (saved.status !== 200) {
      bad(saved.payload?.message ?? `HTTP ${saved.status}`);
      if (!body.groups.length && !body.ruleIds.length) {
        console.log(`
  A channel is told what to send, not just how loud. Add rule groups or rule IDs, for example:
    --groups attack,authentication_failed,intrusion_detection
    --rules 5710,100001`);
      }
      process.exit(1);
    }
    ok(`${existing ? 'updated' : 'added'} "${direct.name}" — ${direct.off ? 'off' : 'delivering'}, level ${direct.level}+, one message per group every ${direct.cooldown} min`);

    if (direct.test) {
      const test = await call('/api/notifications/test', { method: 'POST', body: { ...body, id: saved.payload?.id ?? existing?.id ?? '' } });
      test.status === 200 && test.payload?.status !== 'error'
        ? ok('test message posted to the channel')
        : bad(test.payload?.message ?? `test failed (HTTP ${test.status})`);
    }
  }

  rl.close();
  console.log(`\n${green('Done.')} Check it at ${base}/notifications\n`);
  process.exit(0);
}

// --- Report email -----------------------------------------------------------------------------------

head('Report email');
const emailNow = (await call('/api/reports/email/settings')).payload ?? {};
if (!emailNow.smtp?.configured) {
  warn('SMTP is not configured in .env.local — recipients can be saved, but nothing will be sent.');
  warn('Run: node check-mail.mjs --fix-quotes you@paynext.com.bd');
}
console.log(`  now: to=${(emailNow.email?.to ?? []).join(', ') || '—'}  cc=${(emailNow.email?.cc ?? []).join(', ') || '—'}  daily=${emailNow.email?.dailyEnabled ? 'on' : 'off'}`);

if (await askYes('Set the report email recipients now?')) {
  const to = await ask('To (comma separated)', (emailNow.email?.to ?? []).join(', '));
  const cc = await ask('CC (comma separated, blank for none)', (emailNow.email?.cc ?? []).join(', '));
  const dailyEnabled = await askYes('Email the daily report automatically?', emailNow.email?.dailyEnabled ?? true);
  let sendHour = null;
  if (dailyEnabled) {
    const answer = await ask('Send at which hour (0-23, blank = as soon as the report is written)',
      emailNow.email?.sendHour == null ? '' : String(emailNow.email.sendHour));
    sendHour = answer === '' ? null : Number(answer);
  }
  const saved = await call('/api/reports/email/settings', {
    method: 'PUT',
    body: { to, cc, dailyEnabled, sendHour, webmailUrl: emailNow.email?.webmailUrl ?? '' }
  });
  saved.status === 200
    ? ok(`saved — daily email ${dailyEnabled ? `on${sendHour == null ? '' : ` at ${sendHour}:00`}` : 'off'}`)
    : bad(saved.payload?.message ?? `could not save (HTTP ${saved.status})`);

  if (emailNow.smtp?.configured && (await askYes('Send a test email to those recipients now?'))) {
    // The endpoint takes its own recipient list, so the test goes exactly where it is told.
    const test = await call('/api/reports/email/test', { method: 'POST', body: { to } });
    test.status === 200 && test.payload?.status !== 'error'
      ? ok('test email sent — check the inbox')
      : bad(test.payload?.message ?? `test failed (HTTP ${test.status})`);
  }
}

// --- Scheduled report --------------------------------------------------------------------------------

head('Scheduled report');
const schedule = (await call('/api/reports/schedule')).payload?.schedule ?? {};
console.log(`  now: ${schedule.enabled ? `${schedule.frequency} at ${schedule.hour}:00` : 'off'}`);
if (await askYes('Change the schedule?', !schedule.enabled)) {
  const enabled = await askYes('Run the report on a schedule?', true);
  const frequency = enabled ? await ask('daily or weekly', schedule.frequency ?? 'daily') : (schedule.frequency ?? 'daily');
  const hour = enabled ? Number(await ask('At which hour (0-23)', String(schedule.hour ?? 9))) : (schedule.hour ?? 9);
  const weekday = frequency === 'weekly' ? Number(await ask('Which day (0 = Sunday … 6 = Saturday)', String(schedule.weekday ?? 0))) : 0;
  const saved = await call('/api/reports/schedule', { method: 'PUT', body: { enabled, frequency, hour, weekday } });
  saved.status === 200
    ? ok(enabled ? `saved — ${frequency} at ${hour}:00` : 'schedule turned off')
    : bad(saved.payload?.message ?? `could not save (HTTP ${saved.status})`);
}

// --- Discord ------------------------------------------------------------------------------------------

head('Discord');
const notifications = (await call('/api/notifications')).payload ?? {};
const existing = (notifications.connections ?? []).find((item) => item.type === 'discord');
console.log(existing
  ? `  now: "${existing.name}" — ${existing.enabled ? 'on' : 'off'}, level ${existing.minLevel}+, every ${existing.cooldownMinutes} min`
  : '  now: no Discord connection');

if (await askYes(existing ? 'Change the Discord connection?' : 'Add a Discord connection?', !existing)) {
  const hookUrl = await ask(
    existing ? 'Webhook URL (blank keeps the saved one)' : 'Webhook URL (Discord → Edit Channel → Integrations → Webhooks)',
    ''
  );
  if (!existing && !hookUrl) {
    warn('no webhook URL given — skipping Discord');
  } else {
    const name = await ask('Name for this channel', existing?.name ?? 'SOC alerts');
    const minLevel = Number(await ask('Forward alerts from which level (3-15; 12 = critical only)', String(existing?.minLevel ?? 12)));
    const cooldownMinutes = Number(await ask('At most one message per group every N minutes (5/15/30/60/120/240)', String(existing?.cooldownMinutes ?? 15)));
    const groups = await ask('Which rule groups (comma separated, e.g. attack,authentication_failed)',
      (existing?.groups ?? []).join(', '));
    const ruleIds = await ask('Any single rule IDs as well (comma separated, blank for none)',
      (existing?.ruleIds ?? []).join(', '));
    const enabled = await askYes('Turn delivery on?', true);
    const body = {
      ...(existing ? { id: existing.id } : {}),
      type: 'discord',
      name,
      enabled,
      minLevel,
      cooldownMinutes,
      settings: hookUrl ? { hookUrl } : {},
      ruleIds: list(ruleIds),
      groups: list(groups),
      mutedRules: existing?.mutedRules ?? [],
      template: existing?.template ?? ''
    };
    const saved = await call('/api/notifications', { method: existing ? 'PUT' : 'POST', body });
    if (saved.status === 200) {
      ok(`saved — ${enabled ? 'delivering' : 'off'}, level ${minLevel}+`);
      if (await askYes('Post a test message to that channel now?')) {
        // By id the server reads the saved webhook, so the test works even when the URL was left
        // blank to keep the existing one.
        const test = await call('/api/notifications/test', { method: 'POST', body: { ...body, id: saved.payload?.id ?? existing?.id ?? '' } });
        test.status === 200 && test.payload?.status !== 'error'
          ? ok('test message posted')
          : bad(test.payload?.message ?? `test failed (HTTP ${test.status})`);
      }
    } else {
      bad(saved.payload?.message ?? `could not save (HTTP ${saved.status})`);
    }
  }
}

rl.close();

console.log(`
${green('Done.')} These settings live in the data directory, so they survive every ./deploy.sh.
  Report email + schedule   ${base}/reports/settings
  Discord and the send log  ${base}/notifications
`);
process.exit(0);
