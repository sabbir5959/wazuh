import nodemailer, { type Transporter } from 'nodemailer';
import MailComposer from 'nodemailer/lib/mail-composer';
import { appendToSent, imapEnabled } from './imap-sent';

// Sends report emails through the organisation's mail server over SMTP (the same mailbox the team
// uses in webmail). Server details and the password come only from the environment, never from the
// browser or the data files:
//   SMTP_HOST, SMTP_PORT (587), SMTP_SECURE (true for port 465), SMTP_USER, SMTP_PASS,
//   SMTP_FROM (address only; defaults to SMTP_USER; a display name in it is dropped), SMTP_TLS_SERVER_NAME (optional), SMTP_TLS_INSECURE (optional),
//   SMTP_REQUIRE_TLS (default true on port 587; false only for a trusted internal relay).
// With IMAP_HOST set, a copy of every sent email is also saved to the mailbox's Sent folder.

export type MailAttachment = { filename: string; content: Buffer | string; contentType: string };

/** The signed-in person an email is sent on behalf of; absent for automatic (scheduled) mail. */
export type MailSender = { name: string; email: string };

export type MailResult = { ok: true; messageId: string; savedToSent: boolean } | { ok: false; error: string };

const env = (name: string) => process.env[name]?.trim() || '';

export function smtpStatus() {
  const host = env('SMTP_HOST');
  const user = env('SMTP_USER');
  // Mail goes out as the plain address, with no display name.
  const rawFrom = env('SMTP_FROM') || user;
  const from = (rawFrom.match(/<([^>]+)>/)?.[1] ?? rawFrom).trim();
  return { configured: Boolean(host && user && env('SMTP_PASS') && from), host, from };
}

let cached: { key: string; transport: Transporter } | null = null;

function transport() {
  const port = Number(env('SMTP_PORT') || 587);
  const secure = env('SMTP_SECURE') ? env('SMTP_SECURE') === 'true' : port === 465;
  const key = [env('SMTP_HOST'), port, secure, env('SMTP_USER'), env('SMTP_PASS'), env('SMTP_TLS_SERVER_NAME'), env('SMTP_TLS_INSECURE'), env('SMTP_REQUIRE_TLS')].join('|');
  if (cached?.key === key) return cached.transport;
  const transport = nodemailer.createTransport({
    host: env('SMTP_HOST'),
    port,
    secure,
    // On 587 the connection must be upgraded to TLS before the password is sent.
    requireTLS: !secure && env('SMTP_REQUIRE_TLS') !== 'false',
    auth: { user: env('SMTP_USER'), pass: env('SMTP_PASS') },
    connectionTimeout: 15_000,
    greetingTimeout: 15_000,
    socketTimeout: 60_000,
    tls: {
      ...(env('SMTP_TLS_SERVER_NAME') ? { servername: env('SMTP_TLS_SERVER_NAME') } : {}),
      // Only for a mail server with a self-signed certificate; off unless explicitly set.
      rejectUnauthorized: env('SMTP_TLS_INSECURE') !== 'true'
    }
  });
  cached = { key, transport };
  return transport;
}

// Short, safe reasons for the UI; the full error goes to the server log.
function reason(error: unknown) {
  const err = error as { code?: string; responseCode?: number; message?: string };
  if (err.code === 'EAUTH' || err.responseCode === 535) return 'The mail server rejected the username or password (SMTP_USER / SMTP_PASS).';
  if (err.code === 'ECONNECTION' || err.code === 'ETIMEDOUT' || err.code === 'ESOCKET' || err.code === 'ECONNREFUSED') return `Could not connect to the mail server ${env('SMTP_HOST')}:${env('SMTP_PORT') || 587}. Check SMTP_HOST / SMTP_PORT.`;
  if (err.code === 'EENVELOPE') return 'The mail server refused one of the recipient addresses.';
  // 553/550 on send-as: the mailbox is not allowed to put someone else's address in From.
  if (err.responseCode === 553 || err.responseCode === 550) return 'The mail server refused the sender address: this mailbox is not allowed to send as other people. Ask the mail administrator to allow send-as for the team mailbox.';
  if (err.responseCode === 552) return 'The message is too large for the mail server.';
  return 'The mail server could not send the message.';
}

/**
 * From / Reply-To headers. The email goes out under the signed-in user's own address, with replies
 * going back to them; the envelope sender stays the SMTP mailbox (that is the only login we have).
 * Scheduled mail has no signed-in user, so it goes out as the mailbox itself.
 */
export function senderHeaders(sender: MailSender | null | undefined, mailbox: string) {
  if (!sender?.email) return { from: mailbox, replyTo: undefined as string | undefined };
  return { from: { name: sender.name, address: sender.email }, replyTo: sender.email };
}

export async function sendMail(input: {
  to: string[];
  cc?: string[];
  subject: string;
  text: string;
  attachments?: MailAttachment[];
  /** Who the dashboard is sending for; omitted for scheduled mail, which stays on the team mailbox. */
  sender?: MailSender | null;
}): Promise<MailResult> {
  const status = smtpStatus();
  if (!status.configured) return { ok: false, error: 'Email is not set up on the server (SMTP_HOST, SMTP_USER, SMTP_PASS).' };
  const headers = senderHeaders(input.sender, status.from);
  // The message is built once, so the copy in Sent is byte-for-byte what was delivered.
  const mime = new MailComposer({ from: headers.from, replyTo: headers.replyTo, to: input.to, cc: input.cc?.length ? input.cc : undefined, subject: input.subject, text: input.text, attachments: input.attachments }).compile();
  const messageId = mime.messageId();
  let raw: Buffer;
  try {
    raw = await mime.build();
    await transport().sendMail({ envelope: { from: status.from, to: [...input.to, ...(input.cc ?? [])] }, raw });
  } catch (error) {
    console.error('Email send failed', error);
    return { ok: false, error: reason(error) };
  }
  console.log(`Email sent ${messageId} to ${[...input.to, ...(input.cc ?? [])].join(', ')}`);
  // Saving the copy is best effort: the email has already gone out, so a failure here is only logged.
  let savedToSent = false;
  if (imapEnabled()) {
    try {
      await appendToSent(raw);
      savedToSent = true;
    } catch (error) {
      console.error(`Email ${messageId} sent, but saving a copy to Sent failed`, error);
    }
  }
  return { ok: true, messageId, savedToSent };
}

// --- Address checks ---------------------------------------------------------------------------

const EMAIL = /^[^\s@<>(),;:"\[\]]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/;
export const MAX_RECIPIENTS = 20;

/** Accepts a list or a comma/semicolon/space separated string; throws on any bad address. */
export function parseAddresses(value: unknown, label: string, makeError: (message: string) => Error) {
  const raw = Array.isArray(value) ? value.map(String) : typeof value === 'string' ? value.split(/[\s,;]+/) : value == null ? [] : null;
  if (!raw) throw makeError(`${label} must be a list of email addresses`);
  const list = [...new Set(raw.map((item) => item.trim().toLowerCase()).filter(Boolean))];
  const bad = list.find((item) => item.length > 254 || !EMAIL.test(item));
  if (bad) throw makeError(`${label}: "${bad.slice(0, 80)}" is not a valid email address`);
  if (list.length > MAX_RECIPIENTS) throw makeError(`${label}: at most ${MAX_RECIPIENTS} addresses`);
  return list;
}
