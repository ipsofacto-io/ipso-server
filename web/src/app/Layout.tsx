import {
  CaretRight,
  ClipboardText,
  Compass,
  Cpu,
  Desktop,
  DownloadSimple,
  Funnel,
  List,
  ListChecks,
  MagnifyingGlass,
  Moon,
  Scales,
  SidebarSimple,
  SignOut as SignOutIcon,
  Stamp,
  Sun,
  Tray,
  TreeStructure,
  UserPlus,
  X,
  type Icon,
} from '@phosphor-icons/react';
import { useEffect, useRef, useState } from 'react';
import { Link, Navigate, NavLink, Outlet, useLocation, useNavigate } from 'react-router';

import { calls } from '../api/calls';
import { toApiError } from '../api/client';
import { Wordmark } from '../brand';
import { CommandPalette } from '../components/CommandPalette';
import { shortId } from '../lib/format';
import { notRefused } from '../state/export';
import { useTheme, type ThemePreference } from '../theme';
import { useApp } from './AppContext';

interface NavEntry {
  to: string;
  label: string;
  icon: Icon;
}

interface NavGroup {
  label: string;
  items: NavEntry[];
}

const REGISTRY_NAV: NavEntry[] = [
  { to: '/decisions', label: 'Decisions', icon: Scales },
  { to: '/scopes', label: 'Scopes', icon: TreeStructure },
  { to: '/waivers', label: 'Waivers', icon: Stamp },
];

const REVIEW_NAV: NavEntry[] = [
  { to: '/inbox', label: 'Inbox', icon: Tray },
  { to: '/advisory', label: 'Advisory', icon: Cpu },
  { to: '/premises', label: 'Premises', icon: ListChecks },
];

const COMPLIANCE_NAV: NavEntry[] = [
  { to: '/audit', label: 'Audit', icon: ClipboardText },
  { to: '/extraction', label: 'Decision extraction', icon: Funnel },
];

const AUTH_PATHS = new Set(['/signin', '/signin/tenant', '/invitation']);

const SIDEBAR_STORAGE_KEY = 'ipso-sidebar-collapsed';

function readCollapsed(): boolean {
  try {
    return typeof window !== 'undefined' && window.localStorage?.getItem(SIDEBAR_STORAGE_KEY) === '1';
  } catch {
    return false;
  }
}

function writeCollapsed(collapsed: boolean): void {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(SIDEBAR_STORAGE_KEY, collapsed ? '1' : '0');
    }
  } catch {
    // Ignore storage failures in restricted contexts.
  }
}

interface Crumb {
  label: string;
  to?: string;
}

function safeDecode(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

function breadcrumbsFor(pathname: string): Crumb[] {
  if (pathname === '/' || pathname === '/decisions') return [{ label: 'Registry' }, { label: 'Decisions' }];
  if (pathname === '/decisions/new') return [{ label: 'Decisions', to: '/decisions' }, { label: 'New decision' }];
  if (pathname.startsWith('/decisions/')) {
    const raw = safeDecode(pathname.slice('/decisions/'.length));
    const display = raw.length > 24 ? shortId(raw) : raw;
    return [{ label: 'Decisions', to: '/decisions' }, { label: display }];
  }
  if (pathname === '/scopes') return [{ label: 'Registry' }, { label: 'Scopes' }];
  if (pathname === '/waivers') return [{ label: 'Registry' }, { label: 'Waivers' }];
  if (pathname === '/waivers/new') return [{ label: 'Waivers', to: '/waivers' }, { label: 'Record waiver' }];
  if (pathname === '/inbox') return [{ label: 'Review' }, { label: 'Inbox' }];
  if (pathname === '/advisory') return [{ label: 'Review' }, { label: 'Advisory' }];
  if (pathname === '/premises') return [{ label: 'Review' }, { label: 'Premises' }];
  if (pathname === '/audit') return [{ label: 'Compliance' }, { label: 'Audit' }];
  if (pathname === '/audit/decisions') return [{ label: 'Audit', to: '/audit' }, { label: 'Q1 Applied decisions' }];
  if (pathname === '/audit/beliefs') return [{ label: 'Audit', to: '/audit' }, { label: 'Q2 Belief changes' }];
  if (pathname === '/audit/merges') return [{ label: 'Audit', to: '/audit' }, { label: 'Q3 Merge verdicts' }];
  if (pathname === '/audit/supersessions') return [{ label: 'Audit', to: '/audit' }, { label: 'Q4 Supersession chain' }];
  if (pathname === '/audit/waivers') return [{ label: 'Audit', to: '/audit' }, { label: 'Q5 Expiring waivers' }];
  if (pathname === '/extraction') return [{ label: 'Compliance' }, { label: 'Decision extraction' }];
  if (pathname === '/invitations') return [{ label: 'Admin' }, { label: 'Invitations' }];
  if (pathname === '/export') return [{ label: 'Admin' }, { label: 'Export' }];
  if (pathname === '/supersessions/new') return [{ label: 'Decisions', to: '/decisions' }, { label: 'Record supersession' }];
  if (pathname === '/baselines/new') return [{ label: 'Decisions', to: '/decisions' }, { label: 'Record baseline' }];
  if (pathname === '/pages') return [{ label: 'All pages' }];
  return [{ label: 'Not found' }];
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (target.isContentEditable) return true;
  return Boolean(target.closest('[contenteditable="true"]'));
}

/**
 * Decides whether the menu has an entry that only some roles take. No route says what role a person holds
 * (ADR-0110), so the entry follows the answer of the read its screen makes (ADR-0115, ADR-0127). The layout makes
 * the read once when a session starts, unless the page is open: the page makes the same read and reports what it
 * found.
 */
function useMenuEntry(
  signedIn: boolean | null,
  onItsPage: boolean,
  read: (signal: AbortSignal) => Promise<unknown>,
  shown: boolean | null,
  setShown: (value: boolean | null) => void,
): boolean {
  const onPage = useRef(onItsPage);
  onPage.current = onItsPage;
  const readRef = useRef(read);
  readRef.current = read;
  useEffect(() => {
    if (signedIn !== true) {
      setShown(null);
      return;
    }
    if (onPage.current) return;
    const controller = new AbortController();
    readRef.current(controller.signal).then(
      () => {
        if (!controller.signal.aborted) setShown(true);
      },
      (cause: unknown) => {
        if (!controller.signal.aborted) setShown(notRefused(toApiError(cause).status));
      },
    );
    return () => controller.abort();
  }, [signedIn, setShown]);
  return shown === true;
}

const THEME_OPTIONS: { value: ThemePreference; label: string; icon: Icon }[] = [
  { value: 'system', label: 'System theme', icon: Desktop },
  { value: 'light', label: 'Light theme', icon: Sun },
  { value: 'dark', label: 'Dark theme', icon: Moon },
];

function ThemeSwitch() {
  const { preference, setPreference } = useTheme();
  return (
    <div className="p-theme-switch" role="group" aria-label="Theme">
      {THEME_OPTIONS.map((option) => {
        const OptionIcon = option.icon;
        return (
          <button
            key={option.value}
            type="button"
            className="p-theme-option"
            aria-label={option.label}
            title={option.label}
            aria-pressed={preference === option.value}
            onClick={() => setPreference(option.value)}
          >
            <OptionIcon size={16} weight="regular" aria-hidden="true" />
          </button>
        );
      })}
    </div>
  );
}

function SignOut() {
  const { setSignedIn } = useApp();
  const navigate = useNavigate();
  const [failed, setFailed] = useState(false);

  async function signOut() {
    setFailed(false);
    try {
      await calls.logout();
      setSignedIn(false);
      navigate('/signin');
    } catch {
      setFailed(true);
    }
  }

  return (
    <div className="signout">
      <button type="button" className="p-signout-btn" aria-label="Sign out" onClick={() => void signOut()}>
        <SignOutIcon size={16} weight="regular" aria-hidden="true" />
        <span>Sign out</span>
      </button>
      {failed ? (
        <span className="p-signout-error" role="alert">
          Sign-out failed. Try again.
        </span>
      ) : null}
    </div>
  );
}

export function Layout() {
  const { signedIn, busy, canExport, setCanExport, canInvite, setCanInvite } = useApp();
  const location = useLocation();
  const isAuthRoute = AUTH_PATHS.has(location.pathname);

  const showExport = useMenuEntry(
    signedIn,
    location.pathname === '/export',
    (signal) => calls.currentExport(signal),
    canExport,
    setCanExport,
  );
  const showInvitations = useMenuEntry(
    signedIn,
    location.pathname === '/invitations',
    (signal) => calls.listInvitations({ limit: 1 }, signal),
    canInvite,
    setCanInvite,
  );

  const [collapsed, setCollapsed] = useState<boolean>(() => readCollapsed());
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const main = useRef<HTMLElement>(null);
  const menuButton = useRef<HTMLButtonElement>(null);
  const closeButton = useRef<HTMLButtonElement>(null);
  const first = useRef(true);

  function dismissDrawer() {
    setDrawerOpen(false);
    menuButton.current?.focus();
  }

  useEffect(() => {
    if (!drawerOpen) return;
    closeButton.current?.focus();
    if (typeof window.matchMedia !== 'function') return;
    const mobile = window.matchMedia('(max-width: 960px)');
    function onResize() {
      if (!mobile.matches) setDrawerOpen(false);
    }
    mobile.addEventListener('change', onResize);
    return () => mobile.removeEventListener('change', onResize);
  }, [drawerOpen]);

  function toggleCollapsed() {
    setCollapsed((current) => {
      const next = !current;
      writeCollapsed(next);
      return next;
    });
  }

  // A route change moves focus to the page, so a keyboard or screen reader user starts at its top.
  useEffect(() => {
    setDrawerOpen(false);
    setPaletteOpen(false);
    if (first.current) {
      first.current = false;
      return;
    }
    document.documentElement.scrollTop = 0;
    document.body.scrollTop = 0;
    main.current?.focus({ preventScroll: true });
  }, [location.pathname]);

  // Global keyboard shortcuts for Command Palette (Cmd+K / Ctrl+K / '/') and mobile drawer Escape.
  useEffect(() => {
    if (isAuthRoute) return;
    function onKeyDown(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        if (drawerOpen) dismissDrawer();
        setPaletteOpen((open) => !open);
        return;
      }
      if (event.key === '/' && !event.metaKey && !event.ctrlKey && !event.altKey && !isEditableTarget(event.target)) {
        event.preventDefault();
        if (drawerOpen) dismissDrawer();
        setPaletteOpen(true);
        return;
      }
      if (event.key === 'Escape' && drawerOpen) {
        event.preventDefault();
        dismissDrawer();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [drawerOpen, isAuthRoute]);

  // Chromeless canvas for sign-in, tenant selection, and invitation acceptance routes.
  if (isAuthRoute) {
    return (
      <div className="p-auth-canvas">
        <a className="p-skip-link" href="#main">
          Skip to content
        </a>
        <header className="p-auth-util">
          <ThemeSwitch />
        </header>
        <main id="main" ref={main} tabIndex={-1} className="p-auth-shell">
          <Outlet />
        </main>
      </div>
    );
  }

  const adminItems: NavEntry[] = [
    ...(showInvitations ? [{ to: '/invitations', label: 'Invitations', icon: UserPlus }] : []),
    ...(showExport ? [{ to: '/export', label: 'Export', icon: DownloadSimple }] : []),
  ];

  const groups: NavGroup[] = [
    { label: 'Registry', items: REGISTRY_NAV },
    { label: 'Review', items: REVIEW_NAV },
    { label: 'Compliance', items: COMPLIANCE_NAV },
    ...(adminItems.length > 0 ? [{ label: 'Admin', items: adminItems }] : []),
  ];

  const crumbs = breadcrumbsFor(location.pathname);

  return (
    <>
      <a className="p-skip-link" href="#main" onFocus={() => setDrawerOpen(false)}>
        Skip to content
      </a>
      <div className={collapsed ? 'p-shell p-shell-collapsed' : 'p-shell'}>
        <div
          className={drawerOpen ? 'p-drawer-backdrop p-drawer-backdrop-open' : 'p-drawer-backdrop'}
          aria-hidden="true"
          onClick={dismissDrawer}
        />
        <aside id="workspace-nav" className={drawerOpen ? 'p-sidebar p-sidebar-open' : 'p-sidebar'} aria-label="Workspace">
          <div className="p-sidebar-head">
            <Link to="/" className="p-brand-link" aria-label="ipso, home" onClick={() => setDrawerOpen(false)}>
              <span className="p-brand-mark">
                <Wordmark height={collapsed && !drawerOpen ? 20 : 24} blink={busy} label="ipso" />
              </span>
            </Link>
            <button
              ref={closeButton}
              type="button"
              className="p-icon-btn p-mobile-menu-btn"
              aria-label="Close navigation"
              onClick={dismissDrawer}
            >
              <X size={18} weight="regular" aria-hidden="true" />
            </button>
          </div>
          <nav aria-label="Main" className="p-sidebar-nav">
            {groups.map((group) => (
              <div key={group.label} className="p-nav-group">
                <div className="p-nav-group-label">{group.label}</div>
                {group.items.map((item) => {
                  const ItemIcon = item.icon;
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      title={collapsed ? item.label : undefined}
                      className={({ isActive }) => (isActive ? 'p-nav-item p-nav-item-active' : 'p-nav-item')}
                      onClick={() => setDrawerOpen(false)}
                    >
                      <ItemIcon size={18} weight="regular" aria-hidden="true" />
                      <span className="p-nav-label">{item.label}</span>
                    </NavLink>
                  );
                })}
              </div>
            ))}
          </nav>
          <div className="p-sidebar-foot">
            <Link
              to="/pages"
              className="p-sidebar-foot-link"
              title={collapsed ? 'All pages' : undefined}
              onClick={() => setDrawerOpen(false)}
            >
              <Compass size={16} weight="regular" aria-hidden="true" />
              <span className="p-nav-label">All pages</span>
            </Link>
          </div>
        </aside>

        <div className="p-main" onFocus={drawerOpen ? () => setDrawerOpen(false) : undefined}>
          <header className="p-topbar">
            <div className="p-topbar-left">
              <button
                ref={menuButton}
                type="button"
                className="p-icon-btn p-mobile-menu-btn"
                aria-label="Open navigation"
                aria-controls="workspace-nav"
                aria-expanded={drawerOpen}
                onClick={() => setDrawerOpen(true)}
              >
                <List size={18} weight="regular" aria-hidden="true" />
              </button>
              <button
                type="button"
                className="p-icon-btn p-desktop-rail-btn"
                aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
                aria-expanded={!collapsed}
                onClick={toggleCollapsed}
              >
                <SidebarSimple size={18} weight="regular" aria-hidden="true" />
              </button>
              <nav aria-label="Breadcrumb" className="p-breadcrumbs">
                <ol>
                  {crumbs.map((crumb, index) => {
                    const isLast = index === crumbs.length - 1;
                    return (
                      <li key={`${crumb.label}-${index}`}>
                        {index > 0 ? (
                          <span className="p-breadcrumb-sep" aria-hidden="true">
                            <CaretRight size={12} weight="regular" />
                          </span>
                        ) : null}
                        {isLast ? (
                          <span className="p-breadcrumb-current" aria-current="page">
                            {crumb.label}
                          </span>
                        ) : crumb.to ? (
                          <Link to={crumb.to} className="p-breadcrumb-link">
                            {crumb.label}
                          </Link>
                        ) : (
                          <span className="p-breadcrumb-link">{crumb.label}</span>
                        )}
                      </li>
                    );
                  })}
                </ol>
              </nav>
            </div>
            <div className="p-topbar-right">
              <button
                type="button"
                className="p-cmdk-trigger"
                aria-label="Quick navigation"
                onClick={() => setPaletteOpen(true)}
              >
                <MagnifyingGlass size={16} weight="regular" aria-hidden="true" />
                <span className="p-cmdk-trigger-label">Quick jump</span>
                <kbd className="p-kbd">Cmd K</kbd>
              </button>
              <ThemeSwitch />
              {signedIn ? <SignOut /> : null}
            </div>
          </header>
          <main id="main" ref={main} tabIndex={-1} className="p-content">
            {/* A call the server refused with 401 means there is no session: the sign-in is the page. An invitation or pending tenant choice takes no session. */}
            {signedIn === false ? <Navigate to="/signin" replace /> : <Outlet />}
          </main>
        </div>
      </div>
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        showInvitations={showInvitations}
        showExport={showExport}
      />
    </>
  );
}
