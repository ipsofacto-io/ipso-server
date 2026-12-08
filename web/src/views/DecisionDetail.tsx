import { ArrowLeft, ArrowUpRight, ClockCounterClockwise, FileArrowUp, GitBranch, ShieldWarning } from '@phosphor-icons/react';
import { Link, useParams } from 'react-router';

import { calls } from '../api/calls';
import { useResource, type Resource } from '../api/hooks';
import type { Decision, DecisionHealth, HealthVerdictRef, ScopeCompliance } from '../api/types';
import { AdvisoryVerdictsList } from '../components/AdvisoryVerdictsList';
import { DecisionStatus } from '../components/DecisionStatus';
import { EmptyState } from '../components/EmptyState';
import { ErrorNotice } from '../components/ErrorNotice';
import { LinkButton } from '../components/LinkButton';
import { Loading } from '../components/Loading';
import { ModelLabel } from '../components/ModelLabel';
import { Notice } from '../components/Notice';
import { Page } from '../components/Page';
import { ExternalLink } from '../components/Safe';
import { TableWrap } from '../components/TableWrap';
import { TimeControls, useTimes } from '../components/TimeControls';
import { VerdictReading } from '../components/VerdictReading';
import { formatDate, formatTime, nowAsTime } from '../lib/format';
import { asString } from '../lib/json';
import { safeHttpsUrl } from '../lib/url';
import { checkLines, decisionPath, premiseLines, scopeLines, sourceLines, summarize, supersedes } from '../state/decision';

function criticalityClass(value: string | null): string {
  const normalized = value?.toLowerCase();
  if (normalized === 'critical' || normalized === 'high' || normalized === 'blocking') return 'p-tag p-tag-crit-high';
  if (normalized === 'medium' || normalized === 'med' || normalized === 'warning') return 'p-tag p-tag-crit-med';
  return 'p-tag p-tag-crit-low';
}

export function DecisionDetailView() {
  const { ref = '' } = useParams();
  const { valid, known } = useTimes();
  const decisions = useResource((signal) => calls.getDecision(ref, { valid, known }, signal), [ref, valid, known]);

  return (
    <Page
      title="Decision"
      actions={
        <LinkButton to="/decisions" variant="ghost" size="sm">
          <ArrowLeft size={16} weight="regular" aria-hidden="true" />
          All decisions
        </LinkButton>
      }
    >
      <TimeControls valid={valid} known={known} />
      {decisions.status === 'loading' ? <Loading what="the decision" variant="block" /> : null}
      {decisions.status === 'error' ? <ErrorNotice error={decisions.error} onRetry={decisions.reload} /> : null}
      {decisions.status === 'ready' && decisions.data.decisions.length === 0 ? (
        <EmptyState title="No decision matches this reference.">
          It may not exist, or it may not have been in force at that time.
        </EmptyState>
      ) : null}
      {decisions.status === 'ready'
        ? decisions.data.decisions.map((decision) => (
            <DecisionWorkbench key={`${decision.id}@${decision.version}`} decision={decision} valid={valid} known={known} />
          ))
        : null}
    </Page>
  );
}

function DecisionWorkbench({ decision, valid, known }: { decision: Decision; valid?: string; known?: string }) {
  const d = summarize(decision);
  const statement = asString(decision.body.statement);
  const context = asString(decision.body.context);
  const scopes = scopeLines(decision);
  const checks = checkLines(decision);
  const premises = premiseLines(decision);
  const sources = sourceLines(decision);
  const replaced = supersedes(decision);
  const health = useResource((signal) => calls.getDecisionHealth(d.id, { valid, known }, signal), [d.id, valid, known]);

  return (
    <article className="p-stack-lg" aria-labelledby={`decision-${d.id}`}>
      <header className="p-toolbar-row">
        <div className="p-stack-sm">
          <h2 id={`decision-${d.id}`} className="p-page-title">
            {d.title}
          </h2>
          {d.slug && d.slug !== d.title ? <span className="muted mono">{d.slug}</span> : null}
        </div>
        <DecisionStatus status={d.status} />
      </header>

      <div className="p-workbench">
        <div className="p-workbench-main">
          {d.status === 'superseded' || d.status === 'deprecated' ? <Successor id={d.id} /> : null}

          <section className="p-section" aria-label="Statement">
            <div className="p-section-head">
              <h3 className="p-section-title">Statement</h3>
            </div>
            <div className="p-statement-block">
              {statement ?? <span className="muted">No statement recorded in this decision version.</span>}
            </div>
            {context ? <p className="muted">{context}</p> : null}
          </section>

          {checks.length > 0 ? (
            <section className="p-section" aria-label="Checks">
              <div className="p-section-head">
                <h3 className="p-section-title">Checks</h3>
                <span className="p-toolbar-meta">{checks.length}</span>
              </div>
              <TableWrap>
                <table className="p-table">
                  <caption className="p-sr-only">Checks of this decision</caption>
                  <thead>
                    <tr>
                      <th scope="col">Engine</th>
                      <th scope="col">Reference</th>
                      <th scope="col">Mode</th>
                    </tr>
                  </thead>
                  <tbody>
                    {checks.map((check, index) => (
                      <tr key={`${check.engine}-${index}`}>
                        <td className="mono">{check.engine}</td>
                        <td className="mono">{check.target ?? 'none'}</td>
                        <td>
                          <span className="p-tag">{check.mode ?? 'block'}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </TableWrap>
            </section>
          ) : null}

          {premises.length > 0 ? (
            <section className="p-section" aria-label="Premises">
              <div className="p-section-head">
                <h3 className="p-section-title">Premises</h3>
                <span className="p-toolbar-meta">{premises.length}</span>
              </div>
              <ul className="p-record-list">
                {premises.map((premise) => (
                  <li key={premise.id} className="p-record-row">
                    <div className="p-record-main">
                      <span>{premise.statement}</span>
                      <div className="p-record-meta mono">
                        {premise.id}
                        {premise.every ? `, checked every ${premise.every} days` : ''}
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            </section>
          ) : null}

          <ValidityAndCompliance health={health} />

          {d.edrId ?? d.slug ? <Verdicts decision={(d.edrId ?? d.slug) as string} /> : null}

          <AdvisoryVerdicts decisionID={d.id} />
        </div>

        <aside className="p-workbench-rail" aria-label={`Metadata for ${d.title}`}>
          <div className="p-rail-panel">
            <div className="p-rail-panel-head">Metadata</div>
            <dl className="p-ledger">
              <div className="p-ledger-row">
                <dt className="p-ledger-key">Registry id</dt>
                <dd className="p-ledger-val mono">{d.id}</dd>
              </div>
              <div className="p-ledger-row">
                <dt className="p-ledger-key">Version</dt>
                <dd className="p-ledger-val mono">{d.version}</dd>
              </div>
              {d.slug ? (
                <div className="p-ledger-row">
                  <dt className="p-ledger-key">Slug</dt>
                  <dd className="p-ledger-val mono">{d.slug}</dd>
                </div>
              ) : null}
              <div className="p-ledger-row">
                <dt className="p-ledger-key">Status</dt>
                <dd className="p-ledger-val">
                  <DecisionStatus status={d.status} compact />
                </dd>
              </div>
              <div className="p-ledger-row">
                <dt className="p-ledger-key">Owner</dt>
                <dd className="p-ledger-val mono">{d.owner ?? 'none'}</dd>
              </div>
              <div className="p-ledger-row">
                <dt className="p-ledger-key">Criticality</dt>
                <dd className="p-ledger-val">
                  {d.criticality ? <span className={criticalityClass(d.criticality)}>{d.criticality}</span> : 'none'}
                </dd>
              </div>
              <div className="p-ledger-row">
                <dt className="p-ledger-key">Valid from</dt>
                <dd className="p-ledger-val mono">{d.validFrom ? formatDate(d.validFrom) : 'none'}</dd>
              </div>
              <div className="p-ledger-row">
                <dt className="p-ledger-key">Valid to</dt>
                <dd className="p-ledger-val mono">{d.validTo ? formatDate(d.validTo) : 'open'}</dd>
              </div>
              <div className="p-ledger-row">
                <dt className="p-ledger-key">Review by</dt>
                <dd className="p-ledger-val mono">{d.reviewBy ? formatDate(d.reviewBy) : 'none'}</dd>
              </div>
              {health.status === 'ready' ? (
                <div className="p-ledger-row">
                  <dt className="p-ledger-key">Health</dt>
                  <dd className="p-ledger-val">
                    <div className="p-row-gap">
                      <span className="p-tag">{`validity: ${health.data.validity.state}`}</span>
                      <span className="p-tag">{`compliance: ${health.data.compliance.state}`}</span>
                    </div>
                  </dd>
                </div>
              ) : null}
              {replaced.length > 0 ? (
                <div className="p-ledger-row">
                  <dt className="p-ledger-key">Supersedes</dt>
                  <dd className="p-ledger-val mono">{replaced.join(', ')}</dd>
                </div>
              ) : null}
              {d.tags.length > 0 ? (
                <div className="p-ledger-row">
                  <dt className="p-ledger-key">Tags</dt>
                  <dd className="p-ledger-val">
                    <ul className="p-tag-list">
                      {d.tags.map((tag) => (
                        <li key={tag} className="p-tag">
                          {tag}
                        </li>
                      ))}
                    </ul>
                  </dd>
                </div>
              ) : null}
              {scopes.length > 0 ? (
                <div className="p-ledger-row">
                  <dt className="p-ledger-key">Scope</dt>
                  <dd className="p-ledger-val">
                    <ul className="p-tag-list">
                      {scopes.map((line) => (
                        <li key={line} className="p-tag">
                          {line}
                        </li>
                      ))}
                    </ul>
                  </dd>
                </div>
              ) : null}
              {sources.length > 0 ? (
                <div className="p-ledger-row">
                  <dt className="p-ledger-key">Sources</dt>
                  <dd className="p-ledger-val">
                    <ul className="plain">
                      {sources.map((source) => {
                        const isHttps = safeHttpsUrl(source.url) !== null;
                        return (
                          <li key={source.url} className="p-row-gap">
                            <span>{source.type}:</span>
                            <ExternalLink href={source.url}>{source.url}</ExternalLink>
                            {isHttps ? <ArrowUpRight size={14} weight="regular" aria-hidden="true" /> : null}
                          </li>
                        );
                      })}
                    </ul>
                  </dd>
                </div>
              ) : null}
            </dl>
            <div className="p-rail-panel-head">Actions</div>
            <div className="p-rail-actions">
              <LinkButton to={`/waivers/new?decision=${encodeURIComponent(d.id)}`} size="sm">
                <ShieldWarning size={16} weight="regular" aria-hidden="true" />
                Record a waiver
              </LinkButton>
              <LinkButton to={`/supersessions/new?from=${encodeURIComponent(d.id)}`} size="sm">
                <GitBranch size={16} weight="regular" aria-hidden="true" />
                Supersede this decision
              </LinkButton>
              <LinkButton to={`/baselines/new?decision=${encodeURIComponent(d.id)}`} size="sm">
                <FileArrowUp size={16} weight="regular" aria-hidden="true" />
                Record a baseline
              </LinkButton>
              <LinkButton
                to={`/audit/supersessions?decision=${encodeURIComponent(d.id)}&known=${encodeURIComponent(nowAsTime())}`}
                variant="ghost"
                size="sm"
              >
                <ClockCounterClockwise size={16} weight="regular" aria-hidden="true" />
                Supersession chain of this decision
              </LinkButton>
            </div>
          </div>
        </aside>
      </div>
    </article>
  );
}

/** A superseded or deprecated decision names its successor, which only the supersession chain knows (Q4). */
function Successor({ id }: { id: string }) {
  const chain = useResource((signal) => calls.auditSupersessions(id, { known: nowAsTime() }, signal), [id]);
  if (chain.status !== 'ready') return null;
  const link = chain.data.links.find((candidate) => candidate.from === id);
  if (!link) return null;
  return (
    <Notice tone="info">
      <p>
        Replaced by <Link to={decisionPath(link.to)}>this decision</Link> from {formatTime(link.effective_at)}.
      </p>
    </Notice>
  );
}

const SHOWN = 20;

function VerdictCell({ summary }: { summary?: HealthVerdictRef }) {
  if (!summary) return <span className="muted">none</span>;
  const isBad = summary.result === 'fail' || summary.result === 'error';
  return (
    <div className="p-stack-sm">
      <div className="p-row-gap">
        <span className={isBad ? 'p-tag p-tag-danger result result-bad' : 'p-tag result'}>{summary.result}</span>
        <span className="p-record-meta mono">{`${summary.command}, ${formatTime(summary.evaluated_at)}`}</span>
        {summary.stale ? (
          <span className="p-tag p-tag-danger result result-bad">{`stale > ${summary.max_age_days}d`}</span>
        ) : null}
      </div>
      {summary.model_id ? (
        <dl className="p-ledger">
          <ModelLabel modelID={summary.model_id} promptVersion={summary.prompt_version} />
        </dl>
      ) : null}
    </div>
  );
}

function ValidityAndCompliance({ health }: { health: Resource<DecisionHealth> }) {
  if (health.status === 'loading') return <Loading what="decision health" variant="stack" />;
  if (health.status === 'error') return null;
  const { validity, compliance } = health.data;
  return (
    <section className="p-section" aria-label="Validity and compliance">
      <div className="p-section-head">
        <h3 className="p-section-title">Validity and compliance</h3>
      </div>
      <div className="p-rail-panel">
        <dl className="p-ledger">
          <div className="p-ledger-row">
            <dt className="p-ledger-key">Validity</dt>
            <dd className="p-ledger-val mono">{validity.state}</dd>
          </div>
          <div className="p-ledger-row">
            <dt className="p-ledger-key">Compliance</dt>
            <dd className="p-ledger-val mono">{compliance.state}</dd>
          </div>
        </dl>
      </div>
      {validity.open_premise_reasons.length > 0 ? (
        <ul className="p-record-list">
          {validity.open_premise_reasons.map((alert) => (
            <li key={`${alert.premise_id}-${alert.reason_code}`} className="p-record-row">
              <div className="p-record-main">
                <span className="mono">{alert.premise_id}</span>
                <span className="p-record-meta">
                  {alert.reason_code}
                  {alert.detail ? ` (${alert.detail})` : ''}
                </span>
              </div>
            </li>
          ))}
        </ul>
      ) : null}
      {compliance.scopes.length > 0 ? (
        <TableWrap>
          <table className="p-table">
            <caption className="p-sr-only">Compliance health by scope</caption>
            <thead>
              <tr>
                <th scope="col">Scope</th>
                <th scope="col">Compliance</th>
                <th scope="col">Latest CI (change)</th>
                <th scope="col">Latest live (drift)</th>
              </tr>
            </thead>
            <tbody>
              {compliance.scopes.map((scope: ScopeCompliance, index: number) => (
                <tr key={`${scope.repo ?? '*'}-${scope.env ?? '*'}-${index}`}>
                  <td className="mono">{[scope.repo || 'all repos', scope.env || 'all envs'].join(' / ')}</td>
                  <td className="mono">
                    {scope.state}
                    {scope.waived ? ' (waived)' : ''}
                    {scope.baselined ? ' (baseline)' : ''}
                  </td>
                  <td>
                    <VerdictCell summary={scope.latest_change} />
                  </td>
                  <td>
                    <VerdictCell summary={scope.latest_live} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      ) : null}
    </section>
  );
}

function Verdicts({ decision }: { decision: string }) {
  const verdicts = useResource((signal) => calls.listVerdicts({ decision, limit: SHOWN }, signal), [decision]);
  return (
    <section className="p-section" aria-label="Verdicts">
      <div className="p-section-head">
        <h3 className="p-section-title">Verdicts from CI</h3>
      </div>
      {verdicts.status === 'loading' ? <Loading what="verdicts" variant="table" /> : null}
      {verdicts.status === 'error' && verdicts.error.status !== 401 ? (
        <ErrorNotice error={verdicts.error} onRetry={verdicts.reload} />
      ) : null}
      {verdicts.status === 'ready' && verdicts.data.verdicts.length === 0 ? (
        <p className="muted">No CI run has reported on this decision yet.</p>
      ) : null}
      {verdicts.status === 'ready' && verdicts.data.verdicts.length > 0 ? (
        <TableWrap>
          <table className="p-table">
            <caption className="p-sr-only">Verdicts uploaded by CI runs</caption>
            <thead>
              <tr>
                <th scope="col">Result</th>
                <th scope="col">Mode</th>
                <th scope="col">Violations</th>
                <th scope="col">Repository</th>
                <th scope="col">Run</th>
                <th scope="col" className="p-col-ts">
                  Evaluated
                </th>
              </tr>
            </thead>
            <tbody>
              {verdicts.data.verdicts.map((verdict) => (
                <tr key={verdict.id}>
                  <td>
                    <VerdictReading verdict={verdict} />
                  </td>
                  <td>
                    <span className="p-tag">{verdict.mode}</span>
                  </td>
                  <td className="p-cell-num">{verdict.violations}</td>
                  <td className="mono">{verdict.repo}</td>
                  <td>
                    <ExternalLink href={verdict.run_url}>{`${verdict.run_id}.${verdict.run_attempt}`}</ExternalLink>
                  </td>
                  <td className="p-cell-ts">{formatTime(verdict.evaluated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      ) : null}
      {verdicts.status === 'ready' && verdicts.data.verdicts.length === SHOWN ? (
        <p className="muted">Showing the newest {SHOWN} verdicts.</p>
      ) : null}
    </section>
  );
}

function AdvisoryVerdicts({ decisionID }: { decisionID: string }) {
  const advisory = useResource(
    (signal) => calls.listAdvisoryVerdicts({ decision: decisionID, limit: SHOWN }, signal),
    [decisionID],
  );
  return (
    <section className="p-section" aria-label="Advisory verdicts">
      <div className="p-section-head">
        <h3 className="p-section-title">Advisory verdicts</h3>
      </div>
      {advisory.status === 'loading' ? <Loading what="advisory verdicts" variant="stack" /> : null}
      {advisory.status === 'error' && advisory.error.status !== 401 ? (
        <ErrorNotice error={advisory.error} onRetry={advisory.reload} />
      ) : null}
      {advisory.status === 'ready' && advisory.data.advisory_verdicts.length === 0 ? (
        <p className="muted">No advisory verdict has been recorded for this decision yet.</p>
      ) : null}
      {advisory.status === 'ready' && advisory.data.advisory_verdicts.length > 0 ? (
        <AdvisoryVerdictsList verdicts={advisory.data.advisory_verdicts} showDecision={false} headingLevel={4} />
      ) : null}
      {advisory.status === 'ready' && advisory.data.advisory_verdicts.length === SHOWN ? (
        <p className="muted">Showing the newest {SHOWN} advisory verdicts.</p>
      ) : null}
    </section>
  );
}
