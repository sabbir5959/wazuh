import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { readAuditLog } from '@/lib/wazuh/audit-log';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

export const dynamic = 'force-dynamic';

/** Spreadsheet-safe CSV: quotes doubled, and a leading =/+/-/@ defused so a cell is never a formula. */
function csvCell(value: string | number | boolean | null | undefined) {
  const text = value === null || value === undefined ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
  return `"${safe.replace(/"/g, '""')}"`;
}

export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  try {
    const window = parseTimeWindow(params);
    const page = await readAuditLog({
      start: window.start,
      end: window.end,
      actor: params.get('actor') ?? undefined,
      category: params.get('category') ?? undefined,
      outcome: params.get('outcome') ?? undefined,
      search: params.get('q') ?? undefined,
      limit: params.get('format') === 'csv' ? 2000 : Number(params.get('limit')) || undefined
    });

    if (params.get('format') === 'csv') {
      const header = ['Time (UTC)', 'User', 'Area', 'Action', 'What happened', 'Target', 'Outcome', 'From', 'IP'];
      const rows = page.entries.map((entry) =>
        [
          entry.at,
          entry.actor,
          entry.category,
          entry.action,
          entry.summary,
          entry.target ?? '',
          entry.outcome,
          entry.detail ? Object.entries(entry.detail).map(([key, value]) => `${key}=${value}`).join('; ') : '',
          entry.ip ?? ''
        ].map(csvCell).join(',')
      );
      const day = page.window.end.slice(0, 10);
      return new Response(`${header.map(csvCell).join(',')}\n${rows.join('\n')}\n`, {
        headers: {
          'Content-Type': 'text/csv; charset=utf-8',
          'Content-Disposition': `attachment; filename="audit-trail-${day}.csv"`,
          'Cache-Control': 'no-store'
        }
      });
    }

    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), page });
  } catch (error) {
    console.error('Audit trail read failed', error);
    return jsonOk({ status: 'error', message: 'The audit trail could not be read.' }, 500);
  }
}
