import type { ReactNode } from 'react';

import { Mascot } from '../brand';

export interface EmptyStateProps {
  title: string;
  children?: ReactNode;
  actions?: ReactNode;
}

/** Ipso is idle here: nothing is being checked, and the mascot says no status of its own. */
export function EmptyState({ title, children, actions }: EmptyStateProps) {
  return (
    <div className="p-empty">
      <Mascot state="idle" size={56} label="" />
      <p className="p-empty-title">{title}</p>
      {children ? <div className="p-empty-body">{children}</div> : null}
      {actions ? <div className="p-empty-actions">{actions}</div> : null}
    </div>
  );
}
