import { GitPullRequest, Robot, TerminalWindow, Tray } from '@phosphor-icons/react';
import { useCallback, useState } from 'react';
import { Link } from 'react-router';

import { calls } from '../api/calls';
import type { AgentProposal, CheckProposal, Proposal, ProposalRelation, ProposalRelations } from '../api/types';
import { Code } from '../brand';
import type { Report } from '../components/Confirm';
import { DecisionStatus } from '../components/DecisionStatus';
import { Page } from '../components/Page';
import { Queue, QUEUE_PAGE } from '../components/Queue';
import { ExternalLink } from '../components/Safe';
import { formatTime, shortId } from '../lib/format';
import { asString, asStrings, preview } from '../lib/json';
import { decisionPath } from '../state/decision';
import { proposalTitle } from '../state/draft';
import { CheckActions, ReviewActions } from './ReviewActions';

const RAW_LIMIT = 8_000;

const advisory = 'A person approves it, and it does not block a merge.';

type InboxTab = 'all' | 'proposals' | 'agents' | 'checks';

interface QueueCount {
  loaded: number;
  hasMore: boolean;
  ready: boolean;
}

const INITIAL_COUNT: QueueCount = { loaded: 0, hasMore: false, ready: false };

function formatCount(count: QueueCount): string | null {
  if (!count.ready) return null;
  return count.hasMore ? `${count.loaded}+` : String(count.loaded);
}

function ModelLabel({ modelID, promptVersion }: { modelID: string; promptVersion: string }) {
  return (
    <div className="p-model-label">
      <dt>AI-generated</dt>
      <dd className="mono">{`${modelID}, prompt ${promptVersion}`}</dd>
    </div>
  );
}

function Advisory() {
  return <p className="muted">{advisory}</p>;
}

// The words a reviewer reads for each relation a model can find (ADR-0172).
const relationWords: Record<ProposalRelation['relation'], string> = {
  supersedes: 'Replaces',
  conflicts: 'Conflicts with',
  duplicates: 'Restates',
};

const relationAdvisory = 'A model compared this proposal with the decisions in force. The hint changes nothing: a person decides.';

// How a model judged the proposal relates to decisions in force, with the AI label (ADR-0152, ADR-0172). A title is the one
// the model read and shows as text. The link is built from the decision id the server stored, never from model output.
function Relations({ relations }: { relations?: ProposalRelations }) {
  const hints = (relations?.decisions ?? []).filter((hint) => Object.hasOwn(relationWords, hint.relation));
  if (!relations || hints.length === 0) return null;
  return (
    <section className="relations" aria-label="Decisions in force">
      <h4 className="relations-title">Decisions in force</h4>
      <ul className="relations-list">
        {hints.map((hint) => (
          <li key={hint.decision_id}>
            <span className="relations-word">{relationWords[hint.relation]}</span>{' '}
            <Link to={decisionPath(hint.decision_id)}>{hint.title}</Link>
          </li>
        ))}
      </ul>
      <dl className="p-queue-meta">
        <ModelLabel modelID={relations.model_id} promptVersion={relations.prompt_version} />
      </dl>
      <p className="muted">{relationAdvisory}</p>
    </section>
  );
}

function Raw({ value, title }: { value: unknown; title: string }) {
  return (
    <details>
      <summary>{title}</summary>
      <div className="p-code-wrap" role="group" aria-label={title} tabIndex={0}>
        <Code lang="json">{preview(value, RAW_LIMIT)}</Code>
      </div>
    </details>
  );
}

function PullRequest({ proposal, report }: { proposal: Proposal; report: (report: Report) => void }) {
  return (
    <>
      <header className="p-queue-head">
        <h3 className="p-queue-title">{proposalTitle(proposal.payload)}</h3>
        <DecisionStatus status="proposed" compact />
      </header>
      <dl className="p-queue-meta">
        <div>
          <dt>Pull request</dt>
          <dd>
            <ExternalLink href={proposal.source_url}>{`${proposal.repo}#${proposal.pr_number}`}</ExternalLink>
          </dd>
        </div>
        <div>
          <dt>Confidence</dt>
          <dd className="mono">{Math.round(proposal.confidence * 100)}%</dd>
        </div>
        <ModelLabel modelID={proposal.model_id} promptVersion={proposal.prompt_version} />
        <div>
          <dt>Captured</dt>
          <dd className="mono">{formatTime(proposal.captured_at)}</dd>
        </div>
      </dl>
      <Advisory />
      <Relations relations={proposal.relations} />
      <Raw value={proposal.payload} title="Draft" />
      <ReviewActions
        queue="proposals"
        id={proposal.id}
        payload={proposal.payload}
        sourceUrl={proposal.source_url}
        relations={proposal.relations}
        report={report}
      />
    </>
  );
}

function FromAgent({ proposal, report }: { proposal: AgentProposal; report: (report: Report) => void }) {
  return (
    <>
      <header className="p-queue-head">
        <h3 className="p-queue-title">{proposalTitle(proposal.payload)}</h3>
        <DecisionStatus status="proposed" compact />
      </header>
      <dl className="p-queue-meta">
        <div>
          <dt>Proposed by</dt>
          <dd>A coding agent</dd>
        </div>
        <div>
          <dt>Captured</dt>
          <dd className="mono">{formatTime(proposal.captured_at)}</dd>
        </div>
      </dl>
      <Relations relations={proposal.relations} />
      <Raw value={proposal.payload} title="Draft" />
      <ReviewActions
        queue="agent-proposals"
        id={proposal.id}
        payload={proposal.payload}
        relations={proposal.relations}
        report={report}
      />
    </>
  );
}

// A template check names a built-in template of ipso and holds no rule of its own (ADR-0165).
function TemplateCheck({ proposal, ref, name, report }: { proposal: CheckProposal; ref: string; name: string; report: (report: Report) => void }) {
  const reads = [...asStrings(proposal.spec.resources), ...asStrings(proposal.spec.languages)];
  return (
    <>
      <header className="p-queue-head">
        <h3 className="p-queue-title">{`Check for ${name}`}</h3>
        <DecisionStatus status="proposed" compact />
      </header>
      <dl className="p-queue-meta">
        <div>
          <dt>Decision</dt>
          <dd>
            <Link to={decisionPath(proposal.decision_id)}>Open the decision</Link>
          </dd>
        </div>
        <div>
          <dt>Template</dt>
          <dd>{asString(proposal.spec.title) ?? ref}</dd>
        </div>
        <div>
          <dt>Ref</dt>
          <dd className="mono">{ref}</dd>
        </div>
        <div>
          <dt>Reads</dt>
          <dd className="mono">{reads.length > 0 ? reads.join(', ') : '-'}</dd>
        </div>
        <ModelLabel modelID={proposal.model_id} promptVersion={proposal.prompt_version} />
        <div>
          <dt>Captured</dt>
          <dd className="mono">{formatTime(proposal.captured_at)}</dd>
        </div>
      </dl>
      <Advisory />
      <p className="muted">The model chose this built-in template of ipso. The rule and its tests ship with the ipso version that builds the check.</p>
      <CheckActions
        decisionId={proposal.decision_id}
        id={proposal.id}
        title={`the check for ${name}, captured ${formatTime(proposal.captured_at)}`}
        report={report}
      />
    </>
  );
}

function DraftedCheck({ proposal, report }: { proposal: CheckProposal; report: (report: Report) => void }) {
  const name = `decision ${shortId(proposal.decision_id)}, version ${proposal.decision_version}`;
  if (proposal.ref) return <TemplateCheck proposal={proposal} ref={proposal.ref} name={name} report={report} />;
  const fixtures = proposal.fixtures.length;
  const source = proposal.rego ?? '';
  const rego = source.length > RAW_LIMIT ? `${source.slice(0, RAW_LIMIT)}\n# ... cut` : source;
  return (
    <>
      <header className="p-queue-head">
        <h3 className="p-queue-title">{`Check for ${name}`}</h3>
        <DecisionStatus status="proposed" compact />
      </header>
      <dl className="p-queue-meta">
        <div>
          <dt>Decision</dt>
          <dd>
            <Link to={decisionPath(proposal.decision_id)}>Open the decision</Link>
          </dd>
        </div>
        <div>
          <dt>Engine</dt>
          <dd className="mono">{`${proposal.engine}, ${proposal.target ?? '-'}`}</dd>
        </div>
        <div>
          <dt>Fixtures</dt>
          <dd className="mono">{fixtures} passed</dd>
        </div>
        <div>
          <dt>Repaired</dt>
          <dd>{proposal.repaired ? 'Once, after a first failure' : 'No'}</dd>
        </div>
        <ModelLabel modelID={proposal.model_id} promptVersion={proposal.prompt_version} />
        <div>
          <dt>Captured</dt>
          <dd className="mono">{formatTime(proposal.captured_at)}</dd>
        </div>
      </dl>
      <Advisory />
      <details>
        <summary>Policy</summary>
        <div className="p-code-wrap" role="group" aria-label="Policy source" tabIndex={0}>
          <Code lang="rego">{rego}</Code>
        </div>
      </details>
      <CheckActions
        decisionId={proposal.decision_id}
        id={proposal.id}
        title={`the check for ${name}, captured ${formatTime(proposal.captured_at)}`}
        report={report}
      />
    </>
  );
}

export function InboxView() {
  const [activeTab, setActiveTab] = useState<InboxTab>('all');
  const [counts, setCounts] = useState<{ proposals: QueueCount; agents: QueueCount; checks: QueueCount }>({
    proposals: INITIAL_COUNT,
    agents: INITIAL_COUNT,
    checks: INITIAL_COUNT,
  });

  const recordCount = useCallback((key: 'proposals' | 'agents' | 'checks', size: number, append: boolean) => {
    setCounts((current) => ({
      ...current,
      [key]: {
        loaded: append ? current[key].loaded + size : size,
        hasMore: size === QUEUE_PAGE,
        ready: true,
      },
    }));
  }, []);

  const loadProposals = useCallback(
    async (before: string | undefined, signal: AbortSignal) => {
      const items = (await calls.listProposals({ limit: QUEUE_PAGE, before }, signal)).proposals;
      recordCount('proposals', items.length, before !== undefined);
      return items;
    },
    [recordCount],
  );

  const loadAgents = useCallback(
    async (before: string | undefined, signal: AbortSignal) => {
      const items = (await calls.listAgentProposals({ limit: QUEUE_PAGE, before }, signal)).agent_proposals;
      recordCount('agents', items.length, before !== undefined);
      return items;
    },
    [recordCount],
  );

  const loadChecks = useCallback(
    async (before: string | undefined, signal: AbortSignal) => {
      const items = (await calls.listCheckProposals({ limit: QUEUE_PAGE, before }, signal)).check_proposals;
      recordCount('checks', items.length, before !== undefined);
      return items;
    },
    [recordCount],
  );

  const anyReady = counts.proposals.ready || counts.agents.ready || counts.checks.ready;
  const totalLoaded = counts.proposals.loaded + counts.agents.loaded + counts.checks.loaded;
  const totalHasMore = counts.proposals.hasMore || counts.agents.hasMore || counts.checks.hasMore;
  const allCountLabel = anyReady ? (totalHasMore ? `${totalLoaded}+` : String(totalLoaded)) : null;
  const proposalsCountLabel = formatCount(counts.proposals);
  const agentsCountLabel = formatCount(counts.agents);
  const checksCountLabel = formatCount(counts.checks);

  return (
    <Page
      title="Inbox"
      intro="Drafts that wait for a person. Approve a draft to record it as a decision, or reject it. Approving a drafted check records the answer only: it writes no decision, and an approved check reaches a repository only when someone runs ipso deliver there."
    >
      <div className="p-tabs" role="tablist" aria-label="Inbox queues">
        <button
          type="button"
          role="tab"
          id="inbox-tab-all"
          className="p-tab"
          aria-selected={activeTab === 'all'}
          aria-controls="inbox-panel"
          onClick={() => setActiveTab('all')}
        >
          <Tray size={16} weight="regular" aria-hidden="true" />
          <span>All queues</span>
          {allCountLabel !== null ? <span className="p-tab-count">{allCountLabel}</span> : null}
        </button>
        <button
          type="button"
          role="tab"
          id="inbox-tab-proposals"
          className="p-tab"
          aria-selected={activeTab === 'proposals'}
          aria-controls="inbox-panel"
          onClick={() => setActiveTab('proposals')}
        >
          <GitPullRequest size={16} weight="regular" aria-hidden="true" />
          <span>PR drafts</span>
          {proposalsCountLabel !== null ? <span className="p-tab-count">{proposalsCountLabel}</span> : null}
        </button>
        <button
          type="button"
          role="tab"
          id="inbox-tab-agents"
          className="p-tab"
          aria-selected={activeTab === 'agents'}
          aria-controls="inbox-panel"
          onClick={() => setActiveTab('agents')}
        >
          <Robot size={16} weight="regular" aria-hidden="true" />
          <span>Agent drafts</span>
          {agentsCountLabel !== null ? <span className="p-tab-count">{agentsCountLabel}</span> : null}
        </button>
        <button
          type="button"
          role="tab"
          id="inbox-tab-checks"
          className="p-tab"
          aria-selected={activeTab === 'checks'}
          aria-controls="inbox-panel"
          onClick={() => setActiveTab('checks')}
        >
          <TerminalWindow size={16} weight="regular" aria-hidden="true" />
          <span>Check drafts</span>
          {checksCountLabel !== null ? <span className="p-tab-count">{checksCountLabel}</span> : null}
        </button>
      </div>

      <div id="inbox-panel" role="tabpanel" aria-labelledby={`inbox-tab-${activeTab}`} className="p-stack-lg">
        <div hidden={activeTab !== 'all' && activeTab !== 'proposals'}>
          <Queue
            title="Pull requests"
            intro="Decisions a model found in merged pull requests."
            empty="No pull request waits for review."
            load={loadProposals}
          >
            {(proposal, report) => <PullRequest proposal={proposal} report={report} />}
          </Queue>
        </div>
        <div hidden={activeTab !== 'all' && activeTab !== 'agents'}>
          <Queue
            title="Coding agents"
            intro="Decisions your coding agents proposed."
            empty="No agent has proposed a decision."
            load={loadAgents}
          >
            {(proposal, report) => <FromAgent proposal={proposal} report={report} />}
          </Queue>
        </div>
        <div hidden={activeTab !== 'all' && activeTab !== 'checks'}>
          <Queue
            title="Drafted checks"
            intro="Checks drafted for a decision that passed every fixture. A check is answered once, and a rejected rule is not drafted again for the same version of the decision."
            empty="No drafted check waits for review."
            load={loadChecks}
          >
            {(proposal, report) => <DraftedCheck proposal={proposal} report={report} />}
          </Queue>
        </div>
      </div>
    </Page>
  );
}
