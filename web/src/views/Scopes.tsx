import { CaretDown, CaretRight, TreeStructure } from '@phosphor-icons/react';
import { useMemo, useState } from 'react';

import { calls } from '../api/calls';
import { useResource } from '../api/hooks';
import type { Scope } from '../api/types';
import { EmptyState } from '../components/EmptyState';
import { ErrorNotice } from '../components/ErrorNotice';
import { Loading } from '../components/Loading';
import { Page } from '../components/Page';
import { TimeControls, useTimes } from '../components/TimeControls';

const PAGE = 100;
// A tenant has a few hundred scopes at most. The cap keeps a bad answer from looping the page forever.
const MAX_PAGES = 50;

const DEPTH_CLASSES = [
  'p-depth-0',
  'p-depth-1',
  'p-depth-2',
  'p-depth-3',
  'p-depth-4',
  'p-depth-5',
  'p-depth-6',
  'p-depth-7',
  'p-depth-8',
] as const;

function depthClass(depth: number): string {
  const clamped = Math.max(0, Math.min(depth, DEPTH_CLASSES.length - 1));
  return DEPTH_CLASSES[clamped] ?? 'p-depth-0';
}

/** Reads the whole scope tree, a page at a time (ADR-0090). */
export async function loadAllScopes(signal: AbortSignal, known?: string): Promise<Scope[]> {
  const all: Scope[] = [];
  let before: string | undefined;
  for (let page = 0; page < MAX_PAGES; page += 1) {
    const { scopes } = await calls.listScopes({ known, limit: PAGE, before }, signal);
    all.push(...scopes);
    const last = scopes.at(-1);
    if (scopes.length < PAGE || !last) break;
    before = last.id;
  }
  return all;
}

const REMEMBER_FOR = 30_000;
let remembered: { at: number; scopes: Scope[] } | null = null;

export function forgetScopes(): void {
  remembered = null;
}

/**
 * The scopes, for a view that only labels an id with one (the waivers). The tree view always reads fresh and
 * leaves what it read here, so the two do not walk the same pages one after the other.
 */
export async function scopesForLabels(signal: AbortSignal): Promise<Scope[]> {
  if (remembered && Date.now() - remembered.at < REMEMBER_FOR) return remembered.scopes;
  const scopes = await loadAllScopes(signal);
  remembered = { at: Date.now(), scopes };
  return scopes;
}

interface Node {
  scope: Scope;
  children: Node[];
}

/** A scope whose parent is not in the answer is a root, so a tree never loses a branch. */
export function buildTree(scopes: Scope[]): Node[] {
  const nodes = new Map<string, Node>(scopes.map((scope) => [scope.id, { scope, children: [] }]));
  const roots: Node[] = [];
  for (const node of nodes.values()) {
    const parent = node.scope.parent_id ? nodes.get(node.scope.parent_id) : undefined;
    if (parent && parent !== node) parent.children.push(node);
    else roots.push(node);
  }
  // Nodes that no root reaches sit in a parent cycle. They are shown as roots, so no row is hidden.
  const reached = new Set<string>();
  const walk = (list: Node[]) => {
    for (const node of list) {
      if (reached.has(node.scope.id)) continue;
      reached.add(node.scope.id);
      walk(node.children);
    }
  };
  walk(roots);
  for (const node of nodes.values()) {
    if (!reached.has(node.scope.id)) {
      // Cut the cycle where it is entered, so the branch is drawn once.
      const parent = node.scope.parent_id ? nodes.get(node.scope.parent_id) : undefined;
      if (parent) parent.children = parent.children.filter((child) => child !== node);
      roots.push(node);
      walk([node]);
    }
  }
  const order = (list: Node[], seen = new Set<Node>()) => {
    list.sort((a, b) => a.scope.selector.localeCompare(b.scope.selector));
    for (const node of list) {
      if (seen.has(node)) continue;
      seen.add(node);
      order(node.children, seen);
    }
  };
  order(roots);
  return roots;
}

function Branch({
  nodes,
  depth,
  collapsed,
  onToggle,
}: {
  nodes: Node[];
  depth: number;
  collapsed: ReadonlySet<string>;
  onToggle(id: string): void;
}) {
  if (nodes.length === 0 || depth > 12) return null;
  const indent = depthClass(depth);
  return (
    <ul className="p-tree-list">
      {nodes.map((node) => {
        const hasChildren = node.children.length > 0;
        const isCollapsed = collapsed.has(node.scope.id);
        return (
          <li key={node.scope.id}>
            <div className={`p-tree-row ${indent}`}>
              {hasChildren ? (
                <button
                  type="button"
                  className="p-tree-toggle"
                  aria-expanded={!isCollapsed}
                  aria-label={isCollapsed ? `Expand ${node.scope.selector}` : `Collapse ${node.scope.selector}`}
                  onClick={() => onToggle(node.scope.id)}
                >
                  {isCollapsed ? (
                    <CaretRight size={14} weight="regular" aria-hidden="true" />
                  ) : (
                    <CaretDown size={14} weight="regular" aria-hidden="true" />
                  )}
                </button>
              ) : (
                <span className="p-tree-toggle" aria-hidden="true">
                  <TreeStructure size={14} weight="regular" />
                </span>
              )}
              <div className="p-tree-main">
                <span className="p-tag">{node.scope.kind}</span>
                <span className="p-tree-slug">{node.scope.selector}</span>
                {hasChildren ? (
                  <span className="p-tree-meta">
                    {node.children.length} {node.children.length === 1 ? 'child' : 'children'}
                  </span>
                ) : null}
              </div>
            </div>
            {hasChildren && !isCollapsed ? (
              <Branch nodes={node.children} depth={depth + 1} collapsed={collapsed} onToggle={onToggle} />
            ) : null}
          </li>
        );
      })}
    </ul>
  );
}

export function ScopesView() {
  const { valid, known } = useTimes();
  const [collapsed, setCollapsed] = useState<Set<string>>(() => new Set());
  const scopes = useResource(async (signal) => {
    const all = await loadAllScopes(signal, known);
    if (!known) remembered = { at: Date.now(), scopes: all };
    return all;
  }, [known]);

  const tree = useMemo(() => (scopes.status === 'ready' ? buildTree(scopes.data) : []), [scopes]);

  function toggleNode(id: string) {
    setCollapsed((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  return (
    <Page
      title="Scopes"
      intro="Where a decision applies: the organization, its services and repositories, paths and environments."
    >
      <div className="p-toolbar">
        <TimeControls valid={valid} known={known} />
        {scopes.status === 'ready' && scopes.data.length > 0 ? (
          <div className="p-toolbar-row">
            <span className="p-toolbar-meta">
              {scopes.data.length} {scopes.data.length === 1 ? 'scope' : 'scopes'}
            </span>
          </div>
        ) : null}
      </div>
      {scopes.status === 'loading' ? <Loading what="scopes" variant="stack" /> : null}
      {scopes.status === 'error' ? <ErrorNotice error={scopes.error} onRetry={scopes.reload} /> : null}
      {scopes.status === 'ready' && scopes.data.length === 0 ? (
        <EmptyState title="No scopes yet.">Import your decisions to create them.</EmptyState>
      ) : null}
      {scopes.status === 'ready' && scopes.data.length > 0 ? (
        <div className="p-tree">
          <Branch nodes={tree} depth={0} collapsed={collapsed} onToggle={toggleNode} />
        </div>
      ) : null}
    </Page>
  );
}
