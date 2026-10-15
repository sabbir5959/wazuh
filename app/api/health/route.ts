import { NextRequest } from 'next/server';
import { getIndexerStatus } from '@/lib/wazuh/indexer-client';
import { getManagerStatus } from '@/lib/wazuh/manager-client';
import { jsonOk } from '@/lib/wazuh/api-helpers';

export async function GET(_request: NextRequest) {
  const [manager, indexer] = await Promise.all([getManagerStatus(), getIndexerStatus()]);
  const statuses = [manager.status, indexer.status];

  const status = statuses.every((value) => value === 'demo')
    ? 'demo'
    : statuses.some((value) => value === 'error')
      ? 'error'
      : 'connected';

  const message =
    status === 'connected'
      ? 'Wazuh Connected'
      : status === 'demo'
        ? 'Demo / Not Connected'
        : manager.status === 'error'
          ? manager.message
          : indexer.message;

  return jsonOk({
    status,
    message,
    updatedAt: new Date().toISOString(),
    manager,
    indexer
  });
}
