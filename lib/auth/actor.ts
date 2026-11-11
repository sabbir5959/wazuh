import { headers } from 'next/headers';

/**
 * Username of whoever made the current request (set by middleware.ts), for "created by" / timeline
 * entries. Background jobs have no request and are recorded as "system".
 */
export async function currentActor() {
  try {
    return (await headers()).get('x-soc-user') || 'system';
  } catch {
    return 'system';
  }
}

export async function currentUserId() {
  try {
    return (await headers()).get('x-soc-user-id') || '';
  } catch {
    return '';
  }
}
