import { useId } from 'react';

import type { Scope } from '../api/types';
import { buildTree } from '../views/Scopes';

type Tree = ReturnType<typeof buildTree>;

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

/**
 * The scope tree, to pick from. With `one` a person picks a single scope (a waiver covers one), and with no
 * `one` any number (a decision names up to 100). A group with a legend, so a screen reader says what is asked.
 */
export function ScopePicker({
  legend,
  hint,
  scopes,
  selected,
  onChange,
  one = false,
  error,
}: {
  legend: string;
  hint?: string;
  scopes: readonly Scope[];
  selected: readonly string[];
  onChange(next: string[]): void;
  one?: boolean;
  error?: string;
}) {
  const name = useId();
  const tree = buildTree([...scopes]);
  const describedBy = error ? `${name}-err` : hint ? `${name}-hint` : undefined;

  const toggle = (id: string, checked: boolean) => {
    if (one) onChange(checked ? [id] : []);
    else onChange(checked ? [...selected.filter((s) => s !== id), id] : selected.filter((s) => s !== id));
  };

  return (
    <fieldset className="p-form-section" aria-describedby={describedBy} aria-invalid={error ? true : undefined}>
      <legend className="p-form-legend">{legend}</legend>
      {scopes.length === 0 ? <p className="muted">The tenant has no scope yet. A scope is created through the API first.</p> : null}
      {tree.length > 0 ? (
        <div className="p-tree">
          <Branch nodes={tree} depth={0} name={name} one={one} selected={selected} toggle={toggle} />
        </div>
      ) : null}
      {error ? (
        <div id={`${name}-err`} className="p-field-error">
          {error}
        </div>
      ) : hint ? (
        <div id={`${name}-hint`} className="p-field-hint">
          {hint}
        </div>
      ) : null}
    </fieldset>
  );
}

function Branch({
  nodes,
  depth,
  name,
  one,
  selected,
  toggle,
}: {
  nodes: Tree;
  depth: number;
  name: string;
  one: boolean;
  selected: readonly string[];
  toggle(id: string, checked: boolean): void;
}) {
  if (nodes.length === 0 || depth > 12) return null;
  const indent = depthClass(depth);
  return (
    <ul className="p-tree-list">
      {nodes.map((node) => (
        <li key={node.scope.id}>
          <div className={`p-tree-row ${indent}`}>
            <label className="p-checkbox-row p-tree-main">
              <input
                type={one ? 'radio' : 'checkbox'}
                name={one ? name : undefined}
                checked={selected.includes(node.scope.id)}
                onChange={(event) => toggle(node.scope.id, event.target.checked)}
              />
              <span className="p-tag">{node.scope.kind}</span>{' '}
              <span className="p-tree-slug">{node.scope.selector}</span>
            </label>
          </div>
          <Branch nodes={node.children} depth={depth + 1} name={name} one={one} selected={selected} toggle={toggle} />
        </li>
      ))}
    </ul>
  );
}
