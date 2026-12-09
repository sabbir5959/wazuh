import { headers } from 'next/headers';
import { getSessionUser } from './store';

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

/**
 * Name and email of whoever made the current request, for the From / Reply-To of an email they are
 * sending. Null for scheduled work, and for a user with no email on their account — then the mail
 * stays on the team mailbox.
 */
export async function currentSender(): Promise<{ name: string; email: string } | null> {
  const id = await currentUserId();
  if (!id) return null;
  const session = await getSessionUser(id).catch(() => null);
  const user = session?.user;
  return user?.email ? { name: user.name || user.username, email: user.email } : null;
}
