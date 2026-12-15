import { FunnelSimple, MagnifyingGlass, Plus, X } from '@phosphor-icons/react';
import { useEffect, useId, useMemo, useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router';

import { calls } from '../api/calls';
import { usePages } from '../api/hooks';
import { DecisionRows } from '../components/DecisionRows';
import { EmptyState } from '../components/EmptyState';
import { ErrorNotice } from '../components/ErrorNotice';
import { LinkButton } from '../components/LinkButton';
import { LoadMore } from '../components/LoadMore';
import { Loading } from '../components/Loading';
import { Page } from '../components/Page';
import { TimeControls, useTimes } from '../components/TimeControls';
import { summarize } from '../state/decision';

const PAGE = 50;

export function DecisionsView() {
  const { valid, known } = useTimes();
  const [params, setParams] = useSearchParams();
  const activeQuery = params.get('q')?.trim() ?? '';
  const [queryInput, setQueryInput] = useState(activeQuery);
  const [filter, setFilter] = useState('');
  const searchId = useId();
  const filterId = useId();

  useEffect(() => {
    setQueryInput(activeQuery);
  }, [activeQuery]);

  const pages = usePages(
    async (before, signal) =>
      (
        await calls.listDecisions(
          {
            ...(activeQuery ? { q: activeQuery } : {}),
            valid,
            known,
            limit: PAGE,
            before,
          },
          signal,
        )
      ).decisions,
    PAGE,
    [activeQuery, valid, known],
  );

  function submitSearch(event: FormEvent) {
    event.preventDefault();
    const next = new URLSearchParams(params);
    const trimmed = queryInput.trim();
    if (trimmed) {
      next.set('q', trimmed);
    } else {
      next.delete('q');
    }
    setParams(next);
  }

  function clearSearch() {
    setQueryInput('');
    const next = new URLSearchParams(params);
    next.delete('q');
    setParams(next);
  }

  const shown = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    if (needle === '') return pages.items;
    return pages.items.filter((decision) => {
      const d = summarize(decision);
      return [d.title, d.slug, d.owner, d.criticality].some((text) => text?.toLowerCase().includes(needle));
    });
  }, [pages.items, filter]);

  const countLabel =
    filter.trim() !== ''
      ? `${shown.length} of ${pages.items.length} shown`
      : `${pages.items.length} ${pages.items.length === 1 ? 'decision' : 'decisions'}`;

  return (
    <Page
      title="Decisions"
      intro="The decisions in force, each at its highest version."
      actions={
        <LinkButton to="/decisions/new" variant="primary" size="sm">
          <Plus size={16} weight="regular" aria-hidden="true" />
          New decision
        </LinkButton>
      }
    >
      <div className="p-toolbar">
        <TimeControls valid={valid} known={known} />
        <div className="p-toolbar-row">
          <form className="p-toolbar-search" onSubmit={submitSearch} role="search" aria-label="Full-text search">
            <div className="p-search-box">
              <label htmlFor={searchId} className="p-sr-only">
                Search registry
              </label>
              <span className="p-search-icon" aria-hidden="true">
                <MagnifyingGlass size={16} weight="regular" />
              </span>
              <input
                id={searchId}
                className="p-search-input"
                type="search"
                value={queryInput}
                onChange={(event) => setQueryInput(event.target.value)}
                placeholder="Search titles, slugs, statements, and tags"
              />
            </div>
            <button type="submit" className="p-btn p-btn-secondary p-btn-sm">
              Search
            </button>
            {activeQuery ? (
              <button type="button" className="p-btn p-btn-ghost p-btn-sm" onClick={clearSearch}>
                <X size={14} weight="regular" aria-hidden="true" />
                Clear search
              </button>
            ) : null}
          </form>

          {pages.status === 'ready' && pages.items.length > 0 ? (
            <div className="p-toolbar-filter">
              <div className="p-search-box">
                <label htmlFor={filterId} className="p-sr-only">
                  Filter
                </label>
                <span className="p-search-icon" aria-hidden="true">
                  <FunnelSimple size={16} weight="regular" />
                </span>
                <input
                  id={filterId}
                  className="p-search-input"
                  type="search"
                  value={filter}
                  onChange={(event) => setFilter(event.target.value)}
                  placeholder="Filter loaded decisions"
                />
              </div>
              <span className="p-toolbar-meta">{countLabel}</span>
            </div>
          ) : null}
        </div>
      </div>

      {pages.status === 'loading' ? <Loading what="decisions" variant="table" /> : null}
      {pages.status === 'error' && pages.error ? <ErrorNotice error={pages.error} onRetry={pages.reload} /> : null}
      {pages.status === 'ready' && pages.items.length === 0 ? (
        activeQuery ? (
          <EmptyState
            title="No decisions match this search."
            actions={
              <button type="button" className="p-btn p-btn-secondary p-btn-sm" onClick={clearSearch}>
                Clear search
              </button>
            }
          >
            Try a broader topic or clear the full-text search.
          </EmptyState>
        ) : valid || known ? (
          <EmptyState title="No decisions at the selected times.">Change the times or choose Now to see current decisions.</EmptyState>
        ) : (
          <EmptyState title="No decisions yet.">Your first receipt will appear here.</EmptyState>
        )
      ) : null}
      {pages.status === 'ready' && pages.items.length > 0 ? (
        <>
          {shown.length === 0 ? (
            <div className="p-row-gap">
              <p className="muted" role="status">No loaded decision matches this filter.</p>
              <button type="button" className="p-btn p-btn-secondary p-btn-sm" onClick={() => setFilter('')}>
                Clear filter
              </button>
            </div>
          ) : (
            <DecisionRows decisions={shown} caption="Decisions in force" />
          )}
          {pages.error ? <ErrorNotice error={pages.error} /> : null}
          <LoadMore hasMore={pages.hasMore} loading={pages.loadingMore} onClick={pages.loadMore} />
        </>
      ) : null}
    </Page>
  );
}
