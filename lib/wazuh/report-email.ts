import { currentSender } from '../auth/actor';
import { sendMail, parseAddresses, senderHeaders, smtpStatus, type MailAttachment, type MailResult, type MailSender } from './mailer';
import { readPlatformStore } from './platform-settings';
import { ArchiveInputError, getArchived, markSent, type ArchiveRecord } from './report-archive';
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

/** Called right after the automatic daily report is saved. */
export async function emailDailyReport(record: ArchiveRecord) {
  const { settings } = await readPlatformStore();
  if (!settings.email.dailyEnabled || !settings.email.to.length) return;
  const draft = await emailDraft(record);
  const result = await deliver(record, { to: settings.email.to, cc: settings.email.cc, subject: draft.subject, text: draft.text, attach: ['pdf'] }, 'system');
  if (!result.ok) console.error(`Daily report email failed: ${result.error}`);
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
