import { Link } from 'react-router';

import type { Decision } from '../api/types';
import { formatDate } from '../lib/format';
import { decisionPath, summarize } from '../state/decision';
import { DecisionStatus } from './DecisionStatus';
import { TableWrap } from './TableWrap';

function criticalityClass(value: string | null): string {
  const normalized = value?.toLowerCase();
  if (normalized === 'critical' || normalized === 'high' || normalized === 'blocking') return 'p-tag p-tag-crit-high';
  if (normalized === 'medium' || normalized === 'med' || normalized === 'warning') return 'p-tag p-tag-crit-med';
  return 'p-tag p-tag-crit-low';
}

/** The decisions of a list as a table: the same columns in the registry and in the audit answers. */
export function DecisionRows({ decisions, caption }: { decisions: Decision[]; caption: string }) {
  return (
    <TableWrap>
      <table className="p-table">
        <caption className="p-sr-only">{caption}</caption>
        <thead>
          <tr>
            <th scope="col" className="p-col-status">
              State
            </th>
            <th scope="col">Decision</th>
            <th scope="col">Owner</th>
            <th scope="col" className="p-col-crit">
              Criticality
            </th>
            <th scope="col" className="p-col-ts">
              Review by
            </th>
            <th scope="col">Version</th>
          </tr>
        </thead>
        <tbody>
          {decisions.map((decision) => {
            const d = summarize(decision);
            return (
              <tr key={`${d.id}@${d.version}`}>
                <td>
                  <DecisionStatus status={d.status} compact />
                </td>
                <td>
                  <Link to={decisionPath(d.id)}>{d.title}</Link>
                  {d.slug && d.slug !== d.title ? <div className="muted mono">{d.slug}</div> : null}
                </td>
                <td className="mono">{d.owner ?? 'none'}</td>
                <td>
                  {d.criticality ? (
                    <span className={criticalityClass(d.criticality)}>{d.criticality}</span>
                  ) : (
                    <span className="muted">none</span>
                  )}
                </td>
                <td className="p-cell-ts">{d.reviewBy ? formatDate(d.reviewBy) : 'none'}</td>
                <td className="p-cell-num">{d.version}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </TableWrap>
  );
}
