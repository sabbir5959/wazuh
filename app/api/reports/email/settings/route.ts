import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { smtpStatus } from '@/lib/wazuh/mailer';
import { getPlatformSettings, saveEmailSettings } from '@/lib/wazuh/platform-settings';
import { senderPreview } from '@/lib/wazuh/report-email';
import { archiveError, readJson } from '../../archive/helpers';

export const dynamic = 'force-dynamic';

const smtp = () => {
  const status = smtpStatus();
  return { configured: status.configured, host: status.host, from: status.from };
};

export async function GET() {
  try {
    return jsonOk({ status: 'connected', email: (await getPlatformSettings()).email, smtp: smtp(), sentAs: await senderPreview() });
  } catch (error) {
    return archiveError(error, 'Loading email settings');
  }
}

export async function PUT(request: NextRequest) {
  try {
    const email = await saveEmailSettings(await readJson(request));
    return jsonOk({ status: 'connected', email, smtp: smtp(), sentAs: await senderPreview() });
  } catch (error) {
    return archiveError(error, 'Saving email settings');
  }
}
