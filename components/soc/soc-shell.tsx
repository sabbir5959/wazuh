"use client";

import { useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { ChevronDown, ChevronRight, Eye, Menu, Moon, Sun } from 'lucide-react';
import { PAYNEXT_BRAND } from '@/lib/paynext-brand';
import { Logo } from './logo';
import { can, MODULES, pageModule } from '@/lib/auth/modules';
import { MeProvider, useMe } from '@/components/auth/session-context';
import { UserMenu } from '@/components/auth/user-menu';
import { HealthPill } from '@/components/management/health-pill';
import { NotificationBell } from '@/components/inbox/notification-bell';
import { SOC_NAV_GROUPS } from './navigation';
import { BackLink, startTrail } from './back-link';
import { Breadcrumbs, CrumbProvider } from './breadcrumbs';

// Pages shown on their own, without the header and sidebar.
const BARE_PAGES = ['/login', '/account/password'];

function isActivePath(pathname: string, href: string, exact?: boolean) {
  if (exact) {
    return pathname === href;
  }

  if (href === '/') {
    return pathname === '/';
  }

  return pathname === href || pathname.startsWith(`${href}/`);
}

export function SocShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const bare = BARE_PAGES.includes(pathname);
  return (
    <MeProvider enabled={pathname !== '/login'}>
      {bare ? children : <CrumbProvider><Shell pathname={pathname}>{children}</Shell></CrumbProvider>}
    </MeProvider>
  );
}

function Shell({ pathname, children }: { pathname: string; children: React.ReactNode }) {
  const { me } = useMe();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [sidebarHidden, setSidebarHidden] = useState(false);
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [collapsedGroups, setCollapsedGroups] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(SOC_NAV_GROUPS.map((group) => [group.label, false]))
  );

  useEffect(() => {
    setMobileOpen(false);
  }, [pathname]);

  useEffect(() => {
    try {
      setSidebarHidden(window.localStorage.getItem('paynext-soc-sidebar') === 'hidden');
    } catch {
      // Sidebar stays visible when browser storage is unavailable.
    }
  }, []);

  const toggleSidebar = () => {
    setSidebarHidden((current) => {
      try {
        window.localStorage.setItem('paynext-soc-sidebar', current ? 'visible' : 'hidden');
      } catch {
        // The toggle still works for this session.
      }
      return !current;
    });
  };

  const themeLoaded = useRef(false);

  useEffect(() => {
    // The inline script in app/layout.tsx already applied the saved theme before paint.
    if (document.documentElement.dataset.theme === 'light') setTheme('light');
  }, []);

  useEffect(() => {
    if (!themeLoaded.current) {
      themeLoaded.current = true;
      if (document.documentElement.dataset.theme !== theme) return;
    }
    document.documentElement.dataset.theme = theme;
    try {
      window.localStorage.setItem('paynext-soc-theme', theme);
    } catch {
      // Do not let storage restrictions prevent the selected theme from applying.
    }
  }, [theme]);

  const toggleGroup = (label: string) => {
    setCollapsedGroups((current) => ({ ...current, [label]: !current[label] }));
  };

  const renderThemeToggle = () => (
    <button
      type="button"
      onClick={() => setTheme((current) => current === 'dark' ? 'light' : 'dark')}
      aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
      aria-pressed={theme === 'light'}
      title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
      className="inline-flex h-9 items-center gap-2 rounded-md border border-white/10 bg-white/[0.03] px-3 text-sm text-slate-200 transition hover:bg-white/[0.08]"
    >
      {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
      <span className="hidden sm:inline">{theme === 'dark' ? 'Light mode' : 'Dark mode'}</span>
    </button>
  );

  // Only pages the role can open; nothing until the role is known, so hidden pages never flash.
  const navGroups = useMemo(
    () => SOC_NAV_GROUPS.map((group) => ({ ...group, items: me ? group.items.filter((item) => {
      const module = pageModule(item.href);
      return !module || can(me.permissions, module, 'view');
    }) : [] })).filter((group) => group.items.length),
    [me]
  );

  const currentModule = pageModule(pathname);
  const moduleInfo = MODULES.find((item) => item.key === currentModule);
  const viewOnly = Boolean(me && moduleInfo?.editable && !can(me.permissions, moduleInfo.key, 'edit'));

  const sidebar = (
    <nav className="space-y-4 px-3 py-4" aria-label="Main navigation">
      {navGroups.map((group) => {
        const collapsed = collapsedGroups[group.label];

        return (
          <section key={group.label}>
            <button
              type="button"
              onClick={() => toggleGroup(group.label)}
              aria-expanded={!collapsed}
              className="flex w-full items-center justify-between gap-2 px-2 py-1 text-left"
            >
              {/* A section heading, set apart from the items under it rather than competing with
                  them: smaller and tracked out, but lighter, so it stays easy to read. */}
              <span className="text-xs font-semibold uppercase tracking-[0.12em] text-slate-400">{group.label}</span>
              {collapsed ? <ChevronRight className="h-3.5 w-3.5 text-slate-400" /> : <ChevronDown className="h-3.5 w-3.5 text-slate-400" />}
            </button>
            {!collapsed ? (
              <ul className="mt-1 space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const active = isActivePath(pathname, item.href, item.exact);

                  return (
                    <li key={item.href}>
                      <Link
                        href={item.href}
                        title={item.description}
                        aria-current={active ? 'page' : undefined}
                        // Picking a section starts over: nothing to go back out to from here.
                        onClick={() => startTrail(item.href)}
                        className={`flex items-center gap-2.5 rounded-md border-l-2 px-2.5 py-2 text-sm transition ${active ? 'border-brand-500 bg-brand-500/10 font-semibold text-white' : 'border-transparent font-medium text-slate-200 hover:bg-white/[0.04] hover:text-white'}`}
                      >
                        <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-brand-300' : 'text-slate-400'}`} />
                        <span className="truncate">{item.label}</span>
                      </Link>
                    </li>
                  );
                })}
              </ul>
            ) : null}
          </section>
        );
      })}
    </nav>
  );

  const iconButton = 'inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-white/10 bg-white/[0.03] text-slate-200 transition hover:bg-white/[0.08]';

  return (
    <div className="min-h-screen bg-canvas text-slate-100">
      <header className="sticky top-0 z-30 flex h-16 print:hidden items-center gap-3 border-b border-white/10 bg-surface px-4 lg:px-6">
        <button type="button" onClick={() => setMobileOpen((value) => !value)} className={`${iconButton} lg:hidden`} aria-label="Toggle navigation" aria-expanded={mobileOpen}>
          <Menu className="h-5 w-5" />
        </button>
        <button
          type="button"
          onClick={toggleSidebar}
          aria-pressed={!sidebarHidden}
          title={sidebarHidden ? 'Show sidebar' : 'Hide sidebar'}
          aria-label={sidebarHidden ? 'Show sidebar' : 'Hide sidebar'}
          className={`${iconButton} hidden lg:inline-flex`}
        >
          <Menu className="h-5 w-5" />
        </button>
        <Link href="/" onClick={() => startTrail('/')} className="shrink-0 rounded-lg border border-brand-500/25 bg-brand-500/10 p-1.5 shadow-[0_0_18px_-6px_rgb(16_191_221/0.8)] transition hover:border-brand-500/45 hover:bg-brand-500/[0.16]" title={PAYNEXT_BRAND.platformName} aria-label={`${PAYNEXT_BRAND.platformName} home`}>
          <Logo className="h-7 w-7" />
        </Link>
        {/* Where you came from, which the trail cannot say once a link crosses sections. */}
        <BackLink />
        <div className="hidden min-w-0 border-l border-white/10 pl-3 sm:block">
          {/* The trail replaces the old single page name: every step of it is a way back. */}
          <Breadcrumbs />
        </div>
        <div className="ml-auto flex items-center gap-2 text-sm text-slate-400">
          <span className="hidden items-center gap-1.5 rounded border border-sky-500/30 bg-sky-500/10 px-2.5 py-1 text-sky-300 xl:inline-flex">Production / SOC Environment</span>
          {/* Only for roles that can open /management, where the warning can actually be followed up. */}
          {me && can(me.permissions, 'management', 'view') ? <HealthPill /> : null}
          {/* Only once the session is known, so the bell never polls on the sign-in bounce — and
              only for roles that can be given an incident, since nothing else reaches the bell. */}
          {me && can(me.permissions, 'incidents', 'view') ? <NotificationBell /> : null}
          {renderThemeToggle()}
          <UserMenu />
        </div>
      </header>

      <div className="flex">
        {!sidebarHidden ? (
          <aside className="sticky top-16 hidden print:!hidden h-[calc(100vh-4rem)] w-64 shrink-0 overflow-y-auto border-r border-white/10 bg-surface lg:block">{sidebar}</aside>
        ) : null}

        {mobileOpen ? (
          <div className="fixed inset-x-0 bottom-0 top-16 z-20 overflow-y-auto border-t border-white/10 bg-surface lg:hidden">{sidebar}</div>
        ) : null}

        <main className="min-w-0 flex-1 px-4 py-5 lg:px-6 print:p-0">
          <div className="mx-auto w-full max-w-[1800px]">
            {viewOnly ? (
              <div className="mb-4 flex items-center gap-2 rounded-md border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-sm text-sky-200 print:hidden">
                <Eye className="h-4 w-4 shrink-0" />View only — your role ({me?.role?.name ?? 'none'}) can look at {moduleInfo?.label} but cannot change anything here.
              </div>
            ) : null}
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}

