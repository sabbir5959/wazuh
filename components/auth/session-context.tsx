"use client";

import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { can, pageModule, type Access, type ModuleKey, type Permissions } from '@/lib/auth/modules';

export type Me = {
  user: { id: string; username: string; name: string; email: string; roleId: string; mustChangePassword: boolean };
  role: { id: string; name: string } | null;
  permissions: Permissions;
};

type MeState = { me: Me | null; loading: boolean; refresh: () => void; can: (module: ModuleKey, need?: Access) => boolean };

const MeContext = createContext<MeState>({ me: null, loading: true, refresh: () => undefined, can: () => false });

/** Loads the signed-in user once per page load; the server (middleware) is what actually enforces access. */
export function MeProvider({ enabled, children }: { enabled: boolean; children: React.ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(enabled);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    setLoading(true);
    fetch('/api/auth/me', { cache: 'no-store' })
      .then(async (response) => {
        if (response.status === 401) {
          window.location.href = `/login?next=${encodeURIComponent(window.location.pathname + window.location.search)}`;
          return null;
        }
        return response.ok ? ((await response.json()) as Me) : null;
      })
      .then((data) => { if (alive) setMe(data); })
      .catch(() => undefined)
      .finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
  }, [enabled, tick]);

  const refresh = useCallback(() => setTick((value) => value + 1), []);
  const check = useCallback((module: ModuleKey, need: Access = 'view') => can(me?.permissions, module, need), [me]);

  return <MeContext.Provider value={{ me, loading, refresh, can: check }}>{children}</MeContext.Provider>;
}

export const useMe = () => useContext(MeContext);

/**
 * Whether this role may open a page link. Use it to drop a link the role cannot follow — a warning
 * or a number nobody can act on is worse than no warning, because it looks broken. Pages outside
 * the module map are open to any signed-in user, so they always pass. Until the session has loaded
 * nothing is assumed: links stay plain until we know.
 */
export function useCanOpen() {
  const { me } = useMe();
  return useCallback((href: string) => {
    const path = href.split(/[?#]/)[0] || '/';
    const module = pageModule(path);
    return module ? can(me?.permissions, module, 'view') : Boolean(me);
  }, [me]);
}

export async function signOut() {
  await fetch('/api/auth/logout', { method: 'POST' }).catch(() => undefined);
  window.location.href = '/login';
}
