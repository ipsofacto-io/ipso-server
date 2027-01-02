import {
  ArrowsLeftRight,
  ClipboardText,
  Compass,
  Cpu,
  Desktop,
  DownloadSimple,
  Funnel,
  ListChecks,
  MagnifyingGlass,
  Moon,
  Plus,
  Scales,
  SlidersHorizontal,
  Stamp,
  Sun,
  Tray,
  TreeStructure,
  UserPlus,
  type Icon,
} from '@phosphor-icons/react';
import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { useNavigate } from 'react-router';

import { useTheme, type ThemePreference } from '../theme';

export interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  showInvitations: boolean;
  showExport: boolean;
}

interface CommandItem {
  id: string;
  group: 'Navigate' | 'Author' | 'Audit questions' | 'Appearance';
  label: string;
  hint?: string;
  keywords?: string;
  icon: Icon;
  run: () => void;
}

const GROUP_ORDER: CommandItem['group'][] = ['Navigate', 'Author', 'Audit questions', 'Appearance'];

export function CommandPalette({ open, onClose, showInvitations, showExport }: CommandPaletteProps) {
  const navigate = useNavigate();
  const { preference, setPreference } = useTheme();
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const listId = useId();
  const itemPrefix = useId();

  const items = useMemo<CommandItem[]>(() => {
    const go = (to: string) => () => {
      onClose();
      navigate(to);
    };
    const themeAction = (next: ThemePreference) => () => {
      setPreference(next);
      onClose();
    };

    const nav: CommandItem[] = [
      { id: 'nav-decisions', group: 'Navigate', label: 'Decisions', hint: '/decisions', keywords: 'registry edr rules', icon: Scales, run: go('/decisions') },
      { id: 'nav-scopes', group: 'Navigate', label: 'Scopes', hint: '/scopes', keywords: 'tree hierarchy repos', icon: TreeStructure, run: go('/scopes') },
      { id: 'nav-waivers', group: 'Navigate', label: 'Waivers', hint: '/waivers', keywords: 'exceptions exemptions', icon: Stamp, run: go('/waivers') },
      { id: 'nav-inbox', group: 'Navigate', label: 'Inbox', hint: '/inbox', keywords: 'proposals drafts review queue', icon: Tray, run: go('/inbox') },
      { id: 'nav-advisory', group: 'Navigate', label: 'Advisory', hint: '/advisory', keywords: 'llm verdicts ai', icon: Cpu, run: go('/advisory') },
      { id: 'nav-premises', group: 'Navigate', label: 'Premises', hint: '/premises', keywords: 'probes assumptions', icon: ListChecks, run: go('/premises') },
      { id: 'nav-audit', group: 'Navigate', label: 'Audit', hint: '/audit', keywords: 'compliance questions bitemporal', icon: ClipboardText, run: go('/audit') },
      { id: 'nav-extraction', group: 'Navigate', label: 'Decision extraction', hint: '/extraction', keywords: 'llm ai model consent opt-in privacy compliance', icon: Funnel, run: go('/extraction') },
      ...(showInvitations
        ? [{ id: 'nav-invitations', group: 'Navigate' as const, label: 'Invitations', hint: '/invitations', keywords: 'admin members invite', icon: UserPlus, run: go('/invitations') }]
        : []),
      ...(showExport
        ? [{ id: 'nav-export', group: 'Navigate' as const, label: 'Export', hint: '/export', keywords: 'admin backup bundle download', icon: DownloadSimple, run: go('/export') }]
        : []),
      { id: 'nav-pages', group: 'Navigate', label: 'All pages', hint: '/pages', keywords: 'sitemap index directory', icon: Compass, run: go('/pages') },
    ];

    const author: CommandItem[] = [
      { id: 'author-decision', group: 'Author', label: 'New decision', hint: '/decisions/new', keywords: 'create record edr', icon: Plus, run: go('/decisions/new') },
      { id: 'author-waiver', group: 'Author', label: 'Record waiver', hint: '/waivers/new', keywords: 'create exception', icon: Stamp, run: go('/waivers/new') },
      { id: 'author-supersession', group: 'Author', label: 'Record supersession', hint: '/supersessions/new', keywords: 'replace decision', icon: ArrowsLeftRight, run: go('/supersessions/new') },
      { id: 'author-baseline', group: 'Author', label: 'Record baseline', hint: '/baselines/new', keywords: 'fingerprints violations', icon: SlidersHorizontal, run: go('/baselines/new') },
    ];

    const audit: CommandItem[] = [
      { id: 'audit-q1', group: 'Audit questions', label: 'Q1 Applied decisions', hint: '/audit/decisions', keywords: 'what applied in force', icon: ClipboardText, run: go('/audit/decisions') },
      { id: 'audit-q2', group: 'Audit questions', label: 'Q2 Belief changes', hint: '/audit/beliefs', keywords: 'what changed bitemporal', icon: ClipboardText, run: go('/audit/beliefs') },
      { id: 'audit-q3', group: 'Audit questions', label: 'Q3 Merge verdicts', hint: '/audit/merges', keywords: 'commit check runs', icon: ClipboardText, run: go('/audit/merges') },
      { id: 'audit-q4', group: 'Audit questions', label: 'Q4 Supersession chain', hint: '/audit/supersessions', keywords: 'history replaced', icon: ClipboardText, run: go('/audit/supersessions') },
      { id: 'audit-q5', group: 'Audit questions', label: 'Q5 Expiring waivers', hint: '/audit/waivers', keywords: 'ending soon deadlines', icon: ClipboardText, run: go('/audit/waivers') },
    ];

    const appearance: CommandItem[] = [
      { id: 'theme-system', group: 'Appearance', label: 'Theme: System', hint: preference === 'system' ? 'Active' : 'Follow OS', keywords: 'auto appearance color', icon: Desktop, run: themeAction('system') },
      { id: 'theme-light', group: 'Appearance', label: 'Theme: Light (Cipria)', hint: preference === 'light' ? 'Active' : 'Light', keywords: 'bright day appearance color', icon: Sun, run: themeAction('light') },
      { id: 'theme-dark', group: 'Appearance', label: 'Theme: Dark (Notte)', hint: preference === 'dark' ? 'Active' : 'Dark', keywords: 'night appearance color', icon: Moon, run: themeAction('dark') },
    ];

    return [...nav, ...author, ...audit, ...appearance];
  }, [navigate, onClose, preference, setPreference, showExport, showInvitations]);

  const filtered = useMemo(() => {
    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    if (terms.length === 0) return items;
    return items.filter((item) => {
      const haystack = `${item.label} ${item.group} ${item.hint ?? ''} ${item.keywords ?? ''}`.toLowerCase();
      return terms.every((term) => haystack.includes(term));
    });
  }, [items, query]);

  const grouped = useMemo(() => {
    const out: { group: CommandItem['group']; entries: { item: CommandItem; flatIndex: number }[] }[] = [];
    let flatIndex = 0;
    for (const group of GROUP_ORDER) {
      const entries: { item: CommandItem; flatIndex: number }[] = [];
      for (const item of filtered) {
        if (item.group === group) {
          entries.push({ item, flatIndex });
          flatIndex += 1;
        }
      }
      if (entries.length > 0) out.push({ group, entries });
    }
    return out;
  }, [filtered]);

  useEffect(() => {
    if (!open) return;
    previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setQuery('');
    setActiveIndex(0);
    const frame = window.requestAnimationFrame(() => {
      inputRef.current?.focus();
    });
    return () => {
      window.cancelAnimationFrame(frame);
    };
  }, [open]);

  useEffect(() => {
    if (open) return;
    const prev = previousFocusRef.current;
    if (prev && prev.isConnected) {
      prev.focus();
    }
    previousFocusRef.current = null;
  }, [open]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  const safeIndex = filtered.length > 0 ? Math.min(activeIndex, filtered.length - 1) : -1;
  const activeItem = safeIndex >= 0 ? filtered[safeIndex] : undefined;
  const activeDomId = activeItem ? `${itemPrefix}-${activeItem.id}` : undefined;

  useEffect(() => {
    if (open && activeDomId) document.getElementById(activeDomId)?.scrollIntoView?.({ block: 'nearest' });
  }, [open, activeDomId]);

  if (!open) return null;

  function onDialogKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === 'Escape') {
      event.preventDefault();
      onClose();
      return;
    }
    // The combobox owns option focus. Only the filter and Close are tab stops.
    if (event.key === 'Tab') {
      event.preventDefault();
      if (event.target === inputRef.current) closeRef.current?.focus();
      else inputRef.current?.focus();
      return;
    }
    if (event.target !== inputRef.current) return;
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      if (filtered.length > 0) setActiveIndex((i) => (i + 1) % filtered.length);
      return;
    }
    if (event.key === 'ArrowUp') {
      event.preventDefault();
      if (filtered.length > 0) setActiveIndex((i) => (i - 1 + filtered.length) % filtered.length);
      return;
    }
    if (event.key === 'Home') {
      event.preventDefault();
      if (filtered.length > 0) setActiveIndex(0);
      return;
    }
    if (event.key === 'End') {
      event.preventDefault();
      if (filtered.length > 0) setActiveIndex(filtered.length - 1);
      return;
    }
    if (event.key === 'Enter') {
      if (activeItem) {
        event.preventDefault();
        activeItem.run();
      }
      return;
    }
  }

  return (
    <div
      className="p-cmdk-backdrop"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        className="p-cmdk-dialog"
        role="dialog"
        aria-modal="true"
        aria-label="Quick navigation and actions"
        onKeyDown={onDialogKeyDown}
      >
        <div className="p-cmdk-input-row">
          <MagnifyingGlass size={18} weight="regular" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            className="p-cmdk-input"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Jump to a page, action, audit question, or theme..."
            role="combobox"
            aria-expanded="true"
            aria-controls={listId}
            aria-activedescendant={activeDomId}
            aria-autocomplete="list"
            aria-label="Filter commands"
          />
          <button ref={closeRef} type="button" className="p-btn p-btn-secondary p-btn-sm" onClick={onClose}>
            Close
          </button>
        </div>
        <div id={listId} className="p-cmdk-list" role="listbox" aria-label="Commands">
          {grouped.length === 0 ? (
            <div className="p-cmdk-empty" role="option" aria-disabled="true" aria-selected="false">
              No matching commands. Try a page name or clear the filter.
            </div>
          ) : (
            grouped.map(({ group, entries }) => {
              const groupLabelId = `${itemPrefix}-group-${group.toLowerCase().replace(/[^a-z]+/g, '-')}`;
              return (
                <div key={group} className="p-cmdk-group" role="group" aria-labelledby={groupLabelId}>
                  <div id={groupLabelId} className="p-cmdk-group-label">
                    {group}
                  </div>
                  {entries.map(({ item, flatIndex }) => {
                    const ItemIcon = item.icon;
                    const isSelected = flatIndex === safeIndex;
                    return (
                      <button
                        key={item.id}
                        id={`${itemPrefix}-${item.id}`}
                        type="button"
                        role="option"
                        tabIndex={-1}
                        aria-selected={isSelected}
                        className="p-cmdk-item"
                        onMouseMove={() => {
                          if (!isSelected) setActiveIndex(flatIndex);
                        }}
                        onClick={() => item.run()}
                      >
                        <ItemIcon size={16} weight="regular" aria-hidden="true" />
                        <span>{item.label}</span>
                        {item.hint ? <span className="p-cmdk-item-hint">{item.hint}</span> : null}
                      </button>
                    );
                  })}
                </div>
              );
            })
          )}
        </div>
        <div className="p-cmdk-foot">
          <div className="p-cmdk-legend">
            <span>
              <kbd className="p-kbd">Up</kbd>
              <kbd className="p-kbd">Down</kbd>
              navigate
            </span>
            <span>
              <kbd className="p-kbd">Enter</kbd>
              open
            </span>
            <span>
              <kbd className="p-kbd">Esc</kbd>
              close
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
