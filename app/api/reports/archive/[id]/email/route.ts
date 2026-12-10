import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { smtpStatus } from '@/lib/wazuh/mailer';
import { getArchived } from '@/lib/wazuh/report-archive';
import { emailArchived, emailDraft } from '@/lib/wazuh/report-email';
import { archiveError, readJson } from '../../helpers';
import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';

export const dynamic = 'force-dynamic';

type Context = { params: Promise<{ id: string }> };

// The prefilled email (default recipients, subject, summary text) and whether SMTP is set up.
export async function GET(_request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    const status = smtpStatus();
    return jsonOk({ status: 'connected', smtp: { configured: status.configured, from: status.from }, draft: await emailDraft(await getArchived(id)) });
  } catch (error) {
    return archiveError(error, 'Preparing the email');
  }
}

export async function POST(request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    const body = await readJson(request);
    const result = await emailArchived(id, body);
    const actor = await currentActor();
    const recipients = Array.isArray(body.to) ? body.to.length : String(body.to ?? '').split(/[,;]/).filter((part) => part.trim()).length;
    const record = await getArchived(id).catch(() => null);
    // Recipient addresses stay in the report's own "sent" list; the audit line keeps the count.
    await recordAudit({
      actor,
      category: 'reports',
      action: 'report.email',
      summary: result.ok
        ? `${actor} emailed the report "${record?.title ?? id}" to ${recipients} recipient${recipients === 1 ? '' : 's'}`
        : `${actor} tried to email the report "${record?.title ?? id}" and it failed`,
      target: id,
      outcome: result.ok ? 'ok' : 'error',
      detail: result.ok ? { recipients } : { error: result.error ?? 'unknown' }
    });
    if (!result.ok) return jsonOk({ status: 'error', message: result.error }, 502);
    return jsonOk({ status: 'connected', ok: true, savedToSent: result.savedToSent, record });
  } catch (error) {
    return archiveError(error, 'Sending the email');
  }
}
