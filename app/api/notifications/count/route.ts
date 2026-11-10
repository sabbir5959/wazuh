import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { getUnreadCount } from '@/lib/wazuh/notifications';

export const dynamic = 'force-dynamic';

export async function GET() {
  if (!isIndexerConfigured()) return jsonOk({ unread: null });
  try {
    return jsonOk({ unread: await getUnreadCount() });
  } catch {
    return jsonOk({ unread: null });
  }
}
