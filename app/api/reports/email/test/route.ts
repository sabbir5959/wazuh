import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { sendTestEmail } from '@/lib/wazuh/report-email';
import { archiveError, readJson } from '../../archive/helpers';

export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  try {
    const { result, preview } = await sendTestEmail(await readJson(request));
    return result.ok ? jsonOk({ status: 'connected', ok: true, sentAs: preview }) : jsonOk({ status: 'error', message: result.error }, 502);
  } catch (error) {
    return archiveError(error, 'Sending the test email');
  }
}
