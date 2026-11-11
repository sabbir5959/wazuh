import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getArchived, markSent } from '@/lib/wazuh/report-archive';
import { sendArchivedToDiscord } from '@/lib/wazuh/report-delivery';
import { archiveError, readJson } from '../../helpers';

export const dynamic = 'force-dynamic';

type Context = { params: Promise<{ id: string }> };

export async function POST(request: NextRequest, { params }: Context) {
  try {
    await readJson(request);
    const { id } = await params;
    const result = await sendArchivedToDiscord(await getArchived(id));
    if (!result.ok) return jsonOk({ status: 'error', message: result.error }, 502);
    return jsonOk({ status: 'connected', item: await markSent(id, 'discord') });
  } catch (error) {
    return archiveError(error, 'Sending the report');
  }
}
