// Why mail does or does not go out from this machine, start to finish:
//
//   node check-mail.mjs                      # read the settings, reach the server, log in
//   node check-mail.mjs --fix-quotes         # also repair a password Next would cut short
//   node check-mail.mjs you@paynext.com.bd   # and send one real test message there
//
// Nothing is printed that would leak the password: only its length and whether it survived.
//
// The one trap this exists for: Next's own .env parser ends a value at the first unquoted '#', and
// the mailbox password has one in it. Under Docker that never happened (Compose passed the value
// through), so a working laptop setup can silently fail here with "535 authentication failed".

import { readFileSync, writeFileSync, copyFileSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const file = path.join(root, '.env.local');
const args = process.argv.slice(2);
const fixQuotes = args.includes('--fix-quotes');
const recipient = args.find((item) => item.includes('@'));

const green = (text) => `\u001b[32m${text}\u001b[0m`;
const red = (text) => `\u001b[31m${text}\u001b[0m`;
const amber = (text) => `\u001b[33m${text}\u001b[0m`;
const ok = (text) => console.log(`  ${green('ok')}   ${text}`);
const bad = (text) => console.log(`  ${red('no')}   ${text}`);
const warn = (text) => console.log(`  ${amber('!')}    ${text}`);
const head = (text) => console.log(`\n\u001b[1;36m==> ${text}\u001b[0m`);

let lines;
try {
  lines = readFileSync(file, 'utf8').split(/\r?\n/);
} catch {
  console.error(`No .env.local at ${file}`);
  process.exit(1);
}

/** The whole value as written, quotes and all. */
function rawOf(key) {
  const line = lines.filter((item) => item.startsWith(`${key}=`)).pop();
  return line === undefined ? null : line.slice(key.length + 1);
}

/**
 * The value as it was meant: the whole thing after the '=', with surrounding quotes removed. This
 * is how Docker Compose reads an env_file, which is where this configuration worked — so it is
 * also the yardstick for what Next loses.
 */
function valueOf(key) {
  const raw = rawOf(key);
  if (raw == null) return null;
  const trimmed = raw.trim();
  const quoted = /^'(.*)'$/.exec(trimmed) ?? /^"(.*)"$/.exec(trimmed);
  return quoted ? quoted[1] : trimmed;
}

/** The value Next itself would end up with — the comparison that catches the trap above. */
function asNextReadsIt(key) {
  const raw = rawOf(key);
  if (raw == null) return null;
  const match = /^\s*(?:'([^']*)'|"([^"]*)"|([^#\r\n]*))\s*(?:#.*)?$/.exec(raw);
  if (!match) return raw.trim();
  return (match[1] ?? match[2] ?? match[3] ?? '').trim();
}

head('Settings in .env.local');
const host = valueOf('SMTP_HOST');
const user = valueOf('SMTP_USER');
const pass = valueOf('SMTP_PASS');
const from = valueOf('SMTP_FROM') || user;
const port = Number(valueOf('SMTP_PORT') || 587);
const secure = valueOf('SMTP_SECURE') ? valueOf('SMTP_SECURE') === 'true' : port === 465;
const imapHost = valueOf('IMAP_HOST');

for (const [label, value] of [['SMTP_HOST', host], ['SMTP_USER', user], ['SMTP_FROM', from]]) {
  value ? ok(`${label} = ${value}`) : bad(`${label} is missing — mail cannot be sent without it`);
}
if (!pass) bad('SMTP_PASS is missing');
else ok(`SMTP_PASS is set (${pass.length} characters)`);
ok(`port ${port}${secure ? ' (TLS from the start)' : ' (STARTTLS)'}`);
imapHost ? ok(`IMAP_HOST = ${imapHost} — sent mail is copied to the mailbox`) : warn('IMAP_HOST not set — sent mail is not copied to the Sent folder');

if (!host || !user || !pass) {
  console.log(`\n${red('Stopped')}: fill the missing values in .env.local first.`);
  process.exit(1);
}

head('What Next will actually read');
const seen = asNextReadsIt('SMTP_PASS');
if (seen === pass) {
  ok(`the password survives Next's parser (${seen.length} characters)`);
} else if (!pass.includes('#')) {
  warn(`Next reads ${seen?.length ?? 0} characters where the line holds ${pass.length} — check the quoting of SMTP_PASS`);
} else {
  bad(`Next reads only ${seen?.length ?? 0} of ${pass.length} characters — the value is cut at a '#'`);
  if (fixQuotes) {
    copyFileSync(file, `${file}.bak`);
    const index = lines.findLastIndex((item) => item.startsWith('SMTP_PASS='));
    if (pass.includes("'")) {
      bad("the password contains a single quote — quote it by hand in .env.local");
    } else {
      lines[index] = `SMTP_PASS='${pass}'`;
      writeFileSync(file, lines.join('\n'));
      ok('wrapped SMTP_PASS in single quotes (.env.local.bak kept)');
      warn('restart the app so it reads it:  launchctl kickstart -k gui/$(id -u)/com.paynext.wazuh');
    }
  } else {
    warn('run this again with --fix-quotes to wrap it in single quotes');
  }
}

head(`Reaching ${host}:${port}`);
const reachable = await new Promise((resolve) => {
  const socket = net.connect({ host, port, timeout: 8000 });
  socket.on('connect', () => { socket.end(); resolve(true); });
  socket.on('timeout', () => { socket.destroy(); resolve(false); });
  socket.on('error', () => resolve(false));
});
if (reachable) ok('the mail server accepts a connection from this Mac');
else {
  bad(`no connection — a full-tunnel VPN or a firewall may be blocking outbound ${port}`);
  process.exit(1);
}

head('Logging in');
const { default: nodemailer } = await import('nodemailer');
const transport = nodemailer.createTransport({
  host,
  port,
  secure,
  requireTLS: valueOf('SMTP_REQUIRE_TLS') ? valueOf('SMTP_REQUIRE_TLS') === 'true' : port === 587,
  auth: { user, pass },
  tls: {
    servername: valueOf('SMTP_TLS_SERVER_NAME') || host,
    rejectUnauthorized: valueOf('SMTP_TLS_INSECURE') !== 'true'
  }
});

try {
  await transport.verify();
  ok(`${user} is accepted by the server`);
} catch (error) {
  bad(`login refused: ${error.message}`);
  console.log(`
  535 / authentication failed means one of two things:
    - the password in .env.local is wrong, or the mailbox is locked out, or
    - it was cut short by the '#' (see above) — fix that first and try again.`);
  process.exit(1);
}

if (recipient) {
  head(`Sending a test message to ${recipient}`);
  try {
    const info = await transport.sendMail({
      from,
      to: recipient,
      subject: 'SOC dashboard: mail check',
      text: `This is the mail check from the SOC dashboard on ${process.env.HOSTNAME || 'the Mac mini'}.\nIf you are reading it, scheduled reports and escalations can be emailed from here.`
    });
    ok(`sent — message id ${info.messageId}`);
  } catch (error) {
    bad(`could not send: ${error.message}`);
    process.exit(1);
  }
} else {
  warn('no recipient given — add one to send a real test, e.g. node check-mail.mjs you@paynext.com.bd');
}

console.log(`
${green('Mail is working from this machine.')}
What is left is in the dashboard itself, not here:
  /reports/settings   turn the schedule on, set To and CC, "Send test email"
  /notifications      Discord and other integrations
Those live in the data directory, which is new on this Mac — so they start switched off.`);
