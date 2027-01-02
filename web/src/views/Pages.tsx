import { ArrowRight } from '@phosphor-icons/react';
import { Link } from 'react-router';

import { useApp } from '../app/AppContext';
import { EmptyState } from '../components/EmptyState';
import { LinkButton } from '../components/LinkButton';
import { Page } from '../components/Page';

interface SitemapEntry {
  readonly to: string;
  readonly label: string;
}

interface SitemapGroup {
  readonly heading: string;
  readonly items: readonly SitemapEntry[];
}

export const SITEMAP_GROUPS: readonly SitemapGroup[] = [
  {
    heading: 'Registry',
    items: [
      { to: '/decisions', label: 'Decisions' },
      { to: '/scopes', label: 'Scopes' },
      { to: '/waivers', label: 'Waivers' },
    ],
  },
  {
    heading: 'Authoring',
    items: [
      { to: '/decisions/new', label: 'New decision' },
      { to: '/waivers/new', label: 'Record a waiver' },
      { to: '/supersessions/new', label: 'Record a supersession' },
      { to: '/baselines/new', label: 'Record a baseline' },
    ],
  },
  {
    heading: 'Review',
    items: [
      { to: '/inbox', label: 'Inbox' },
      { to: '/advisory', label: 'Advisory verdicts' },
      { to: '/premises', label: 'Premises' },
    ],
  },
  {
    heading: 'Compliance',
    items: [
      { to: '/audit', label: 'Audit' },
      { to: '/audit/decisions', label: 'Q1: What applied' },
      { to: '/audit/beliefs', label: 'Q2: What changed' },
      { to: '/audit/merges', label: 'Q3: At a merge' },
      { to: '/audit/supersessions', label: 'Q4: Supersessions' },
      { to: '/audit/waivers', label: 'Q5: Waivers ending soon' },
      { to: '/extraction', label: 'Decision extraction' },
    ],
  },
  {
    heading: 'Admin',
    items: [
      { to: '/invitations', label: 'Invitations' },
      { to: '/export', label: 'Export' },
      { to: '/signin', label: 'Sign in' },
    ],
  },
];

/** Every page a person can open, apart from a step that belongs to one of these. */
export const PAGES = SITEMAP_GROUPS.flatMap((group) => group.items);

/** A second way to reach each page. The menu is the first (WCAG 2.4.5). */
export function PagesView() {
  const { canInvite, canExport } = useApp();
  const visibleGroups = SITEMAP_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((entry) => {
      if (entry.to === '/invitations') return canInvite === true;
      if (entry.to === '/export') return canExport === true;
      return true;
    }),
  })).filter((group) => group.items.length > 0);

  return (
    <Page title="All pages" intro="Every page of the app. A record, a waiver and a sign-in are opened from the page they belong to.">
      <div className="p-sitemap-grid">
        {visibleGroups.map((group) => (
          <section key={group.heading} className="p-sitemap-group" aria-labelledby={`sitemap-${group.heading.toLowerCase()}`}>
            <h2 id={`sitemap-${group.heading.toLowerCase()}`} className="p-section-title">
              {group.heading}
            </h2>
            <ul className="p-sitemap-list">
              {group.items.map((page) => (
                <li key={page.to}>
                  <Link to={page.to} className="p-sitemap-link">
                    <ArrowRight size={14} weight="regular" aria-hidden="true" />
                    <span>{page.label}</span>
                  </Link>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </Page>
  );
}

/** Fallback view for routes that do not exist. */
export function NotFoundView() {
  return (
    <Page title="Not found">
      <EmptyState
        title="This page does not exist."
        actions={
          <LinkButton to="/decisions" variant="primary">
            Back to decisions
          </LinkButton>
        }
      >
        Use the menu to find what you were looking for.
      </EmptyState>
    </Page>
  );
}
