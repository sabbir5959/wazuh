import { currentSender } from '../auth/actor';
import { sendMail, parseAddresses, senderHeaders, smtpStatus, type MailAttachment, type MailResult, type MailSender } from './mailer';
import { currentSlot, readPlatformStore, recordDailyEmail, withPlatformStore } from './platform-settings';
import { ArchiveInputError, dailyDueForEmail, getArchived, markSent, type ArchiveRecord } from './report-archive';
import { exportFileName, toCsv } from './report-export';
import { toPdf } from './report-pdf';
import { emailBody, reportSubject } from './report-text';

// Emails a saved report (PDF attached, CSV optional) to seniors over SMTP, and records who it went to.

export const EMAIL_ATTACHMENTS = ['pdf', 'csv'] as const;
type AttachmentKind = (typeof EMAIL_ATTACHMENTS)[number];

const MAX_SUBJECT = 200;
const MAX_MESSAGE = 10_000;

async function attachmentsFor(record: ArchiveRecord, kinds: AttachmentKind[], org: { orgName: string; timezone: string }): Promise<MailAttachment[]> {
  const out: MailAttachment[] = [];
  if (kinds.includes('pdf')) out.push({ filename: exportFileName(record, 'pdf'), content: await toPdf(record, org), contentType: 'application/pdf' });
  if (kinds.includes('csv')) out.push({ filename: exportFileName(record, 'csv'), content: toCsv(record), contentType: 'text/csv; charset=utf-8' });
  return out;
}

async function deliver(record: ArchiveRecord, mail: { to: string[]; cc: string[]; subject: string; text: string; attach: AttachmentKind[] }, by?: string): Promise<MailResult> {
  const { settings } = await readPlatformStore();
  const org = { orgName: settings.orgName, timezone: settings.timezone };
  // `by === 'system'` is the scheduled daily report: nobody clicked it, so it stays on the mailbox.
  const sender = by === 'system' ? null : await currentSender();
  const result = await sendMail({
    to: mail.to,
    cc: mail.cc,
    subject: mail.subject,
    text: mail.text,
    attachments: await attachmentsFor(record, mail.attach, org),
    sender
  });
  if (result.ok) await markSent(record.id, 'email', [...mail.to, ...mail.cc], by);
  return result;
}

/** How the From / Reply-To of an email sent right now by this user would read. */
export async function senderPreview() {
  const mailbox = smtpStatus().from;
  const sender = await currentSender();
  const headers = senderHeaders(sender, mailbox);
  const from = typeof headers.from === 'string' ? headers.from : `${headers.from.name} <${headers.from.address}>`;
  return { from, replyTo: headers.replyTo ?? null, mailbox, sender };
}

/** Draft shown in the "Email to senior" dialog. */
export async function emailDraft(record: ArchiveRecord) {
  const { settings } = await readPlatformStore();
  const org = { orgName: settings.orgName, timezone: settings.timezone };
  const link = settings.dashboardUrl ? `${settings.dashboardUrl}/reports/archive/${record.id}` : undefined;
  const preview = await senderPreview();
  return {
    to: settings.email.to,
    cc: settings.email.cc,
    subject: reportSubject(record),
    text: emailBody(record, org, link, preview.sender?.email || smtpStatus().from || undefined),
    webmailUrl: settings.email.webmailUrl,
    sentAs: preview
  };
}

/** From the dialog: { to, cc, subject, message, attach: ['pdf', 'csv'] }. */
export async function emailArchived(id: string, body: Record<string, unknown>) {
  const error = (message: string) => new ArchiveInputError(message);
  const to = parseAddresses(body.to, 'To', error);
  if (!to.length) throw error('Add at least one recipient');
  const cc = parseAddresses(body.cc, 'CC', error).filter((item) => !to.includes(item));
  const subject = typeof body.subject === 'string' ? body.subject.replace(/[\r\n]+/g, ' ').trim() : '';
  if (!subject || subject.length > MAX_SUBJECT) throw error(`Subject must be 1–${MAX_SUBJECT} characters`);
  const text = typeof body.message === 'string' ? body.message.trim() : '';
  if (!text || text.length > MAX_MESSAGE) throw error(`Message must be 1–${MAX_MESSAGE} characters`);
  const attach = (Array.isArray(body.attach) ? body.attach : ['pdf']).filter((item): item is AttachmentKind => EMAIL_ATTACHMENTS.includes(item as AttachmentKind));
  return deliver(await getArchived(id), { to, cc, subject, text, attach });
}

/**
 * Called right after the automatic daily report is saved. Nobody is watching when this runs, so the
 * outcome is stored: Report Settings shows it, and a failure (a rejected mailbox password, say) is
 * not left to the server log alone.
 */
export async function emailDailyReport(record: ArchiveRecord) {
  const { settings } = await readPlatformStore();
  if (!settings.email.dailyEnabled || !settings.email.to.length) return;
  const to = [...settings.email.to, ...settings.email.cc];
  const draft = await emailDraft(record);
  const result = await deliver(record, { to: settings.email.to, cc: settings.email.cc, subject: draft.subject, text: draft.text, attach: ['pdf'] }, 'system');
  if (!result.ok) console.error(`Daily report email failed: ${result.error}`);
  await recordDailyEmail({ at: new Date().toISOString(), ok: result.ok, to, ...(result.ok ? {} : { error: result.error }) })
    .catch((error) => console.error('Could not record the daily email result', error));
}

/** Sends a test, so sending under the signed-in user's address can be proven against the real mail server. */
export async function sendTestEmail(body: Record<string, unknown>) {
  const to = parseAddresses(body.to, 'To', (message) => new ArchiveInputError(message));
  if (!to.length) throw new ArchiveInputError('Add a recipient for the test');
  const preview = await senderPreview();
  const sender: MailSender | null = preview.sender;
  const result = await sendMail({
    to,
    subject: 'SOC dashboard: test email',
    text: [
      'Email delivery from the SOC dashboard works.',
      '',
      `From: ${preview.from}`,
      preview.replyTo ? `Replies go to: ${preview.replyTo}` : `Replies go to: ${preview.mailbox}`,
      `Sent through the team mailbox ${preview.mailbox}.`,
      '',
      sender ? `— ${sender.name}` : '— SOC dashboard'
    ].join('\n'),
    sender
  });
  return { result, preview };
}

// How long after the chosen hour a missed send is still worth making.
const GRACE_MS = 6 * 3_600_000;

let sending = false;

/**
 * Once a minute: when the daily email is set to go at a fixed time rather than as soon as the
 * report is written, this sends the newest report that has not gone out yet.
 */
export async function runDailyEmailOnce() {
  if (sending) return;
  sending = true;
  try {
    const { settings, state } = await readPlatformStore();
    const { dailyEnabled, sendHour, to } = settings.email;
    if (!dailyEnabled || sendHour == null || !to.length) return;
    const slot = currentSlot({ enabled: true, frequency: 'daily', hour: sendHour, weekday: 0 }, settings.timezone);
    if (!slot || (state.lastDailyEmailSlot && Date.parse(state.lastDailyEmailSlot) >= slot.getTime())) return;
    const claim = () => withPlatformStore((store) => { store.state.lastDailyEmailSlot = slot.toISOString(); });
    // A slot missed by hours (the server was down) is given up on rather than sent in the middle of
    // the night; inside that window the send is simply tried again on the next minute.
    if (Date.now() - slot.getTime() > GRACE_MS) return void (await claim());
    // Nothing to send yet: the slot stays unclaimed, so a send time that falls a few minutes before
    // the report is written (say 18:00 for a day that ends at 18:00) still goes out once it exists.
    const record = await dailyDueForEmail(new Date(slot.getTime() - 86_400_000));
    if (!record) return;
    // The slot is claimed before sending, so a rejected mailbox is not retried every minute; the
    // failure is reported on Report Settings instead.
    await claim();
    await emailDailyReport(record);
  } catch (error) {
    console.error('Timed daily report email failed', error);
  } finally {
    sending = false;
  }
}
