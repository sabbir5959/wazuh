import { NextRequest } from 'next/server';
import { currentActor } from '@/lib/auth/actor';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { AttackEmailError, emailUnblocked, MAX_SELECTION, unblockedDraft, type UnblockedQuery } from '@/lib/wazuh/attack-email';
import { recordAudit } from '@/lib/wazuh/audit-log';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { smtpStatus } from '@/lib/wazuh/mailer';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

export const dynamic = 'force-dynamic';

// Emails the list of attacks that were not blocked, as the page is currently filtered.
//
// Guarded by the reports module, not by the one that owns the Attacks page: sending mail from the
// dashboard goes out under the organisation's mailbox, which is a reporting right. The URL lives
// here because the data does; lib/auth/modules.ts carries that split, and the page hides the
// button from a role that would only be refused.

/** The rows the analyst ticked, if any: document ids, deduped and capped. */
function idsOf(raw: unknown): string[] | null {
  const list = typeof raw === 'string'
    ? raw.split(',')
    : Array.isArray(raw) ? raw : [];
  const ids = [...new Set(list.map((item) => String(item).trim()).filter((item) => item && item.length <= 128))];
  return ids.length ? ids.slice(0, MAX_SELECTION) : null;
}

/** The window, agent and filter the page is showing: what the email is a copy of. */
function queryOf(request: NextRequest, ids?: unknown): UnblockedQuery {
  const params = request.nextUrl.searchParams;
  const agent = params.get('agent')?.trim() ?? '';
  return {
    window: parseTimeWindow(params),
    agent: /^\d{1,8}$/.test(agent) ? agent : null,
    kind: params.get('kind'),
    sort: params.get('sort') === 'severity' ? 'severity' : 'recent',
    // The draft carries them in the URL, the send in the body: the send may be a long selection,
    // and a few hundred ids do not belong in a request line.
    ids: idsOf(ids === undefined ? params.get('ids') : ids)
  };
}

export async function GET(request: NextRequest) {
  if (!isIndexerConfigured()) return jsonOk({ status: 'demo', message: 'Wazuh Indexer is not configured' }, 503);
  try {
    const status = smtpStatus();
    return jsonOk({ status: 'connected', smtp: { configured: status.configured, from: status.from }, draft: await unblockedDraft(queryOf(request)) });
  } catch (error) {
    console.error('Unblocked email draft error', error);
    return jsonOk({ status: 'error', message: 'Could not prepare the email' }, 500);
  }
}

export async function POST(request: NextRequest) {
  if (!request.headers.get('content-type')?.includes('application/json')) {
    return jsonOk({ status: 'error', message: 'Content-Type must be application/json' }, 400);
  }
  if (!isIndexerConfigured()) return jsonOk({ status: 'demo', message: 'Wazuh Indexer is not configured' }, 503);

  const body = (await request.json().catch(() => ({}))) as Record<string, unknown>;
  try {
    const result = await emailUnblocked(queryOf(request, body.ids), body);
    const actor = await currentActor();
    // The addresses themselves are not written to the audit trail; the count is enough to show
    // that mail left the dashboard, and who sent it.
    await recordAudit({
      actor,
      category: 'reports',
      action: 'attacks.email',
      summary: result.ok
        ? `${actor} emailed ${result.rows} unblocked attack${result.rows === 1 ? '' : 's'} to ${result.to.length} recipient${result.to.length === 1 ? '' : 's'}`
        : `${actor} tried to email the unblocked attacks and it failed`,
      target: null,
      outcome: result.ok ? 'ok' : 'error',
      detail: result.ok ? { recipients: result.to.length, rows: result.rows } : { error: result.error ?? 'unknown' }
    });
    if (!result.ok) return jsonOk({ status: 'error', message: result.error }, 502);
    return jsonOk({ status: 'connected', ok: true, rows: result.rows, savedToSent: result.savedToSent });
  } catch (error) {
    if (error instanceof AttackEmailError) return jsonOk({ status: 'error', message: error.message }, 400);
    console.error('Unblocked email error', error);
    return jsonOk({ status: 'error', message: 'Could not send the email' }, 500);
  }
}
