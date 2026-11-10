import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { isIndexerConfigured } from '@/lib/wazuh/indexer-client';
import { getAlertDelivery } from '@/lib/wazuh/manager-client';
import { NotificationInputError, getNotificationFeed, invalidateUnreadCount, updateNotifications } from '@/lib/wazuh/notifications';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  if (!isIndexerConfigured()) return jsonOk({ status: 'demo', message: 'Wazuh Indexer is not configured', updatedAt: new Date().toISOString(), feed: null, delivery: null });
  try {
    const window = parseTimeWindow(request.nextUrl.searchParams);
    const [feed, delivery] = await Promise.all([getNotificationFeed(window), getAlertDelivery().catch(() => null)]);
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), feed, delivery });
  } catch (error) {
    console.error('Notification feed error', error);
    return jsonOk({ status: 'error', message: 'Unable to load notifications', updatedAt: new Date().toISOString(), feed: null, delivery: null });
  }
}

// Requiring a JSON content type makes browsers preflight cross-site writes, which this API never allows.
export async function POST(request: NextRequest) {
  try {
    if (!request.headers.get('content-type')?.includes('application/json')) throw new NotificationInputError('Content-Type must be application/json');
    const body = await request.json().catch(() => { throw new NotificationInputError('Invalid JSON body'); });
    const updated = await updateNotifications(body);
    invalidateUnreadCount();
    return jsonOk({ status: 'connected', updated });
  } catch (error) {
    if (error instanceof NotificationInputError) return jsonOk({ status: 'error', message: error.message }, 400);
    console.error('Notification store error', error);
    return jsonOk({ status: 'error', message: 'Notification store unavailable' }, 500);
  }
}
