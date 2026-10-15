"use client";

import { useEffect, useState } from 'react';

// Fetches a local API route and refetches whenever the URL or `tick` changes; a null URL waits.
export function useApi<T>(url: string | null, tick: number) {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (url === null) return;
    const controller = new AbortController();
    setLoading(true);
    fetch(url, { cache: 'no-store', signal: controller.signal })
      .then(async (response) => {
        const payload = await response.json();
        if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
        setData(payload);
        setError(null);
      })
      .catch((reason) => {
        if (!controller.signal.aborted) setError(reason instanceof Error ? reason.message : 'Request failed');
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [url, tick]);

  // Keep previous data visible during background refreshes; only show skeletons on first load.
  return { data, loading, initialLoading: loading && data === null, error };
}
