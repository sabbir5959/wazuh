import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { smtpStatus } from '@/lib/wazuh/mailer';
import { getPlatformSettings, saveEmailSettings } from '@/lib/wazuh/platform-settings';
import { archiveError, readJson } from '../../archive/helpers';

export const dynamic = 'force-dynamic';

const smtp = () => {
  const status = smtpStatus();
  return { configured: status.configured, host: status.host, from: status.from };
};

export async function GET() {
  try {
    return jsonOk({ status: 'connected', email: (await getPlatformSettings()).email, smtp: smtp() });
  } catch (error) {
    return archiveError(error, 'Loading email settings');
  }
}

export async function PUT(request: NextRequest) {
  try {
    return jsonOk({ status: 'connected', email: await saveEmailSettings(await readJson(request)), smtp: smtp() });
  } catch (error) {
    return archiveError(error, 'Saving email settings');
  }
}
