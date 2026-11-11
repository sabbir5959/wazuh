import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getPlatformSettings } from '@/lib/wazuh/platform-settings';
import { listArchive } from '@/lib/wazuh/report-archive';
import { zimbraAutocomplete, zimbraEnabled, type ContactSuggestion } from '@/lib/wazuh/zimbra-contacts';

export const dynamic = 'force-dynamic';

const LIMIT = 10;

// Addresses already used from the dashboard (default recipients and past report emails), newest first.
async function recentAddresses() {
  const [settings, items] = await Promise.all([getPlatformSettings(), listArchive()]);
  const seen = new Set<string>();
  const sent = items.flatMap((item) => item.sent ?? []).sort((a, b) => Date.parse(b.at) - Date.parse(a.at)).flatMap((entry) => entry.to ?? []);
  for (const email of [...settings.email.to, ...settings.email.cc, ...sent]) seen.add(email.toLowerCase());
  return [...seen];
}

// ?q=ari → up to 10 suggestions from the dashboard's recent recipients and Zimbra (directory + contacts).
export async function GET(request: NextRequest) {
  const query = (request.nextUrl.searchParams.get('q') ?? '').trim().slice(0, 100);
  if (query.length < 2) return jsonOk({ status: 'connected', suggestions: [], zimbra: zimbraEnabled() });

  const needle = query.toLowerCase();
  const recent: ContactSuggestion[] = (await recentAddresses().catch(() => []))
    .filter((email) => email.includes(needle))
    .slice(0, 5)
    .map((email) => ({ name: '', email, source: 'recent' }));

  let directory: ContactSuggestion[] = [];
  let warning: string | undefined;
  if (zimbraEnabled()) {
    try {
      directory = await zimbraAutocomplete(query, LIMIT);
    } catch (error) {
      console.error('Zimbra autocomplete failed', error);
      warning = 'Zimbra suggestions are unavailable right now';
    }
  }

  // Zimbra entries carry names, so they win over the same address from the recent list.
  const merged = new Map<string, ContactSuggestion>();
  for (const item of [...directory, ...recent]) if (!merged.has(item.email)) merged.set(item.email, item);
  return jsonOk({ status: 'connected', suggestions: [...merged.values()].slice(0, LIMIT), zimbra: zimbraEnabled(), ...(warning ? { warning } : {}) });
}
