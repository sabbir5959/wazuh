import { NextRequest, NextResponse } from 'next/server';
import { getPlatformSettings } from '@/lib/wazuh/platform-settings';
import { getArchived } from '@/lib/wazuh/report-archive';
import { toPdf } from '@/lib/wazuh/report-pdf';
import { EXPORT_FORMATS, exportFileName, toCsv, toHtml, type ExportFormat } from '@/lib/wazuh/report-export';
import { archiveError } from '../../helpers';

export const dynamic = 'force-dynamic';

type Context = { params: Promise<{ id: string }> };

const TYPES: Record<ExportFormat, string> = { pdf: 'application/pdf', html: 'text/html; charset=utf-8', csv: 'text/csv; charset=utf-8', json: 'application/json; charset=utf-8' };

// ?format=pdf|html|csv|json  ·  ?inline=1 opens the HTML in the browser (for printing to PDF) instead of downloading it.
export async function GET(request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    const format = (request.nextUrl.searchParams.get('format') ?? 'html') as ExportFormat;
    if (!EXPORT_FORMATS.includes(format)) return NextResponse.json({ status: 'error', message: 'format must be pdf, html, csv or json' }, { status: 400 });
    const [record, settings] = await Promise.all([getArchived(id), getPlatformSettings()]);
    const org = { orgName: settings.orgName, timezone: settings.timezone };
    const body = format === 'pdf' ? new Uint8Array(await toPdf(record, org)) : format === 'html' ? toHtml(record, org) : format === 'csv' ? toCsv(record) : JSON.stringify(record, null, 2);
    const inline = format === 'html' && request.nextUrl.searchParams.get('inline') === '1';
    return new NextResponse(body, {
      headers: {
        'Content-Type': TYPES[format],
        'Content-Disposition': `${inline ? 'inline' : 'attachment'}; filename="${exportFileName(record, format)}"`,
        'Cache-Control': 'no-store',
        // The exported page has no scripts; this keeps it that way even if report text were crafted.
        'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; img-src data:",
        'X-Content-Type-Options': 'nosniff'
      }
    });
  } catch (error) {
    return archiveError(error, 'Exporting the report');
  }
}
