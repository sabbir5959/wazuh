// A small disk cache in front of the public feeds.
//
// Three reasons it is on disk rather than in memory. The container is restarted often enough that
// an in-memory cache would mean a cold fetch on most page loads; NVD allows five requests per
// thirty seconds without a key and a handful of analysts refreshing would spend that; and a feed
// being down should not blank the page when a copy from an hour ago would answer the question just
// as well. When a refresh fails we keep serving the last good copy and say how old it is, which is
// the honest thing to show someone deciding whether they have seen today's news.

import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';

type Entry<T> = { fetchedAt: string; data: T };

const dir = () => path.join(process.env.INCIDENTS_DATA_DIR?.trim() || path.join(process.cwd(), 'data'), 'advisories');
const fileFor = (key: string) => path.join(dir(), `${key}.json`);

async function read<T>(key: string): Promise<Entry<T> | null> {
  try {
    const parsed = JSON.parse(await readFile(fileFor(key), 'utf8')) as Entry<T>;
    return parsed && typeof parsed.fetchedAt === 'string' ? parsed : null;
  } catch {
    return null;
  }
}

async function write<T>(key: string, entry: Entry<T>) {
  const file = fileFor(key);
  await mkdir(path.dirname(file), { recursive: true });
  // Written beside the target and moved into place, so a reader never sees half a file.
  const temporary = `${file}.${process.pid}.tmp`;
  await writeFile(temporary, JSON.stringify(entry), 'utf8');
  await rename(temporary, file);
}

export type Cached<T> = {
  data: T | null;
  fetchedAt: string | null;
  /** Set when the newest attempt failed. The data, if any, is then the last good copy. */
  error: string | null;
  stale: boolean;
};

/**
 * Returns the cached copy when it is younger than `ttlMs`, otherwise refetches. A failed refetch
 * falls back to whatever is on disk and reports both: the caller shows the age and the reason.
 */
export async function cached<T>(
  key: string,
  ttlMs: number,
  fetcher: () => Promise<{ status: 'ok'; data: T } | { status: 'error'; message: string }>
): Promise<Cached<T>> {
  const existing = await read<T>(key);
  const age = existing ? Date.now() - Date.parse(existing.fetchedAt) : Number.POSITIVE_INFINITY;
  if (existing && Number.isFinite(age) && age < ttlMs) {
    return { data: existing.data, fetchedAt: existing.fetchedAt, error: null, stale: false };
  }

  const result = await fetcher();
  if (result.status === 'ok') {
    const entry = { fetchedAt: new Date().toISOString(), data: result.data };
    await write(key, entry).catch(() => {});
    return { data: entry.data, fetchedAt: entry.fetchedAt, error: null, stale: false };
  }

  return {
    data: existing?.data ?? null,
    fetchedAt: existing?.fetchedAt ?? null,
    error: result.message,
    stale: Boolean(existing)
  };
}

/** A plain persistent value, no TTL: used by the watch job to remember what it has announced. */
export async function readState<T>(key: string): Promise<T | null> {
  return (await read<T>(key))?.data ?? null;
}

export async function writeState<T>(key: string, data: T): Promise<void> {
  await write(key, { fetchedAt: new Date().toISOString(), data }).catch(() => {});
}
