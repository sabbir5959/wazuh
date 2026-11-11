// Recipient suggestions from Zimbra, the same ones webmail shows while typing in To: the company
// directory (GAL) and the mailbox's contacts. Uses Zimbra's SOAP AutoCompleteRequest with the
// SMTP account's login. ZIMBRA_URL (e.g. https://rmail.colocity.host) enables it; without it the
// base URL falls back to https://IMAP_HOST.

export type ContactSuggestion = { name: string; email: string; source: 'directory' | 'contacts' | 'recent'; group?: boolean };

const env = (name: string) => process.env[name]?.trim() || '';
const TOKEN_TTL_MS = 6 * 3_600_000;
const TIMEOUT_MS = 8_000;

function baseUrl() {
  const raw = env('ZIMBRA_URL') || (env('IMAP_HOST') ? `https://${env('IMAP_HOST')}` : '');
  if (!raw) return '';
  try {
    const url = new URL(raw);
    return url.protocol === 'https:' ? url.origin : '';
  } catch {
    return '';
  }
}

export const zimbraEnabled = () => Boolean(baseUrl() && env('SMTP_USER') && env('SMTP_PASS'));

// Kept on globalThis because Next can load this module once per route.
const shared = globalThis as typeof globalThis & { __zimbraToken?: { value: string; until: number; key: string } };

async function soap(body: Record<string, unknown>, token?: string) {
  const response = await fetch(`${baseUrl()}/service/soap`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ Header: { context: { _jsns: 'urn:zimbra', format: { type: 'js' }, ...(token ? { authToken: { _content: token } } : {}) } }, Body: body }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
    cache: 'no-store'
  });
  const payload = (await response.json().catch(() => null)) as { Body?: Record<string, any> } | null;
  const fault = payload?.Body?.Fault;
  if (!response.ok || fault) {
    const error = new Error(`Zimbra: ${fault?.Detail?.Error?.Code ?? response.status}`) as Error & { code?: string };
    error.code = fault?.Detail?.Error?.Code;
    throw error;
  }
  return payload?.Body ?? {};
}

async function authToken(force = false) {
  const key = `${baseUrl()}|${env('SMTP_USER')}|${env('SMTP_PASS')}`;
  const cached = shared.__zimbraToken;
  if (!force && cached && cached.key === key && cached.until > Date.now()) return cached.value;
  const body = await soap({ AuthRequest: { _jsns: 'urn:zimbraAccount', account: { by: 'name', _content: env('SMTP_USER') }, password: { _content: env('SMTP_PASS') } } });
  const value = body.AuthResponse?.authToken?.[0]?._content ?? body.AuthResponse?.authToken?._content;
  if (!value) throw new Error('Zimbra: no auth token');
  shared.__zimbraToken = { value, until: Date.now() + TOKEN_TTL_MS, key };
  return value;
}

// A match's `email` is like `"Arif Sheikh" <arif_sheikh@paynext.com.bd>` (or a plain address).
function parseMatch(match: Record<string, any>): ContactSuggestion | null {
  const raw = String(match.email ?? '');
  const email = (raw.match(/<([^>]+)>/)?.[1] ?? raw).trim().toLowerCase();
  if (!email.includes('@')) return null;
  const name = String(match.display ?? match.fullName ?? ([match.first, match.last].filter(Boolean).join(' ') || raw.match(/^"?([^"<]+?)"?\s*</)?.[1] || '')).trim();
  return { name, email, source: match.type === 'gal' ? 'directory' : 'contacts', ...(match.isGroup ? { group: true } : {}) };
}

export async function zimbraAutocomplete(query: string, limit = 10): Promise<ContactSuggestion[]> {
  if (!zimbraEnabled()) return [];
  const request = (token: string) => soap({ AutoCompleteRequest: { _jsns: 'urn:zimbraMail', name: query, includeGal: 1, limit } }, token);
  let body: Record<string, any>;
  try {
    body = await request(await authToken());
  } catch (error) {
    // An expired token gets one fresh login; anything else is reported to the caller.
    if ((error as { code?: string }).code !== 'service.AUTH_EXPIRED' && (error as { code?: string }).code !== 'service.AUTH_REQUIRED') throw error;
    body = await request(await authToken(true));
  }
  const matches = ([] as Record<string, any>[]).concat(body.AutoCompleteResponse?.match ?? []);
  return matches.map(parseMatch).filter((item): item is ContactSuggestion => item !== null);
}
