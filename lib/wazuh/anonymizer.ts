export type Anonymizer = 'tor' | 'vpn' | 'hosting';

// Free public lists; each list tries its sources in order so a blocked domain falls back to a mirror.
const SOURCES: Record<Anonymizer, string[]> = {
  tor: [
    'https://check.torproject.org/torbulkexitlist',
    'https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst'
  ],
  vpn: ['https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt'],
  hosting: ['https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt']
};
const REFRESH_MS = 6 * 60 * 60 * 1000;
const RETRY_MS = 10 * 60 * 1000;

// Sorted, non-overlapping [start, end] IPv4 ranges as unsigned 32-bit numbers.
type RangeList = { starts: Uint32Array; ends: Uint32Array };
type ListState = { ranges: RangeList | null; nextRefresh: number; pending: Promise<void> | null };

const lists: Record<Anonymizer, ListState> = {
  tor: { ranges: null, nextRefresh: 0, pending: null },
  vpn: { ranges: null, nextRefresh: 0, pending: null },
  hosting: { ranges: null, nextRefresh: 0, pending: null }
};

function ipv4ToNumber(ip: string) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    const octet = Number(part);
    if (!/^\d{1,3}$/.test(part) || octet > 255) return null;
    value = value * 256 + octet;
  }
  return value;
}

function parseList(text: string): RangeList {
  const ranges: Array<[number, number]> = [];
  for (const line of text.split('\n')) {
    const [ip, bits = '32'] = line.trim().split('/');
    const start = ipv4ToNumber(ip);
    const prefix = Number(bits);
    if (start === null || !(prefix >= 0 && prefix <= 32)) continue;
    const size = 2 ** (32 - prefix);
    const base = start - (start % size);
    ranges.push([base, base + size - 1]);
  }
  ranges.sort((a, b) => a[0] - b[0]);

  const merged: Array<[number, number]> = [];
  for (const range of ranges) {
    const last = merged[merged.length - 1];
    if (last && range[0] <= last[1] + 1) last[1] = Math.max(last[1], range[1]);
    else merged.push([...range]);
  }
  return { starts: Uint32Array.from(merged, (range) => range[0]), ends: Uint32Array.from(merged, (range) => range[1]) };
}

function contains({ starts, ends }: RangeList, value: number) {
  let low = 0;
  let high = starts.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (value < starts[mid]) high = mid - 1;
    else if (value > ends[mid]) low = mid + 1;
    else return true;
  }
  return false;
}

async function refresh(kind: Anonymizer) {
  const state = lists[kind];
  for (const url of SOURCES[kind]) {
    try {
      const response = await fetch(url, { cache: 'no-store', signal: AbortSignal.timeout(15000) });
      if (!response.ok) continue;
      const ranges = parseList(await response.text());
      if (ranges.starts.length === 0) continue;
      state.ranges = ranges;
      state.nextRefresh = Date.now() + REFRESH_MS;
      return;
    } catch {
      // Try the next source.
    }
  }
  // Every source failed: keep the previous list (if any) and retry sooner.
  state.nextRefresh = Date.now() + RETRY_MS;
}

// Refreshes stale lists; the first call waits for the download, later refreshes happen in the background.
export async function loadAnonymizerLists() {
  await Promise.all((Object.keys(lists) as Anonymizer[]).map(async (kind) => {
    const state = lists[kind];
    if (Date.now() >= state.nextRefresh && !state.pending) {
      state.pending = refresh(kind).finally(() => { state.pending = null; });
    }
    if (!state.ranges && state.pending) await state.pending;
  }));
  return (Object.keys(lists) as Anonymizer[]).filter((kind) => lists[kind].ranges);
}

// Tor wins over VPN, VPN over generic hosting. IPv6 is not covered by these lists.
export function classifyAnonymizer(ip: string): Anonymizer | null {
  const value = ipv4ToNumber(ip);
  if (value === null) return null;
  for (const kind of ['tor', 'vpn', 'hosting'] as const) {
    const ranges = lists[kind].ranges;
    if (ranges && contains(ranges, value)) return kind;
  }
  return null;
}
