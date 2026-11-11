import { sendMail, parseAddresses, smtpStatus, type MailAttachment, type MailResult } from './mailer';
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
  const result = await sendMail({ to: mail.to, cc: mail.cc, subject: mail.subject, text: mail.text, attachments: await attachmentsFor(record, mail.attach, org) });
  if (result.ok) await markSent(record.id, 'email', [...mail.to, ...mail.cc], by);
  return result;
}

/** Draft shown in the "Email to senior" dialog. */
export async function emailDraft(record: ArchiveRecord) {
  const { settings } = await readPlatformStore();
  const org = { orgName: settings.orgName, timezone: settings.timezone };
  const link = settings.dashboardUrl ? `${settings.dashboardUrl}/reports/archive/${record.id}` : undefined;
  return { to: settings.email.to, cc: settings.email.cc, subject: reportSubject(record), text: emailBody(record, org, link, smtpStatus().from || undefined), webmailUrl: settings.email.webmailUrl };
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

export async function sendTestEmail(body: Record<string, unknown>) {
  const to = parseAddresses(body.to, 'To', (message) => new ArchiveInputError(message));
  if (!to.length) throw new ArchiveInputError('Add a recipient for the test');
  const from = smtpStatus().from;
  return sendMail({ to, subject: 'SOC dashboard: test email', text: `Email delivery from the SOC dashboard works.\n\nReports and escalations sent from the dashboard will arrive from ${from}.\n\n— ${from}` });
}
