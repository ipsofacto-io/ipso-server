import { Power } from '@phosphor-icons/react';
import { useEffect, useRef, useState } from 'react';

import { calls } from '../api/calls';
import { useResource } from '../api/hooks';
import type { LLMPolicy } from '../api/types';
import { Confirm, useActionsFocus, type Report } from '../components/Confirm';
import { ErrorNotice } from '../components/ErrorNotice';
import { Loading } from '../components/Loading';
import { Notice } from '../components/Notice';
import { Page } from '../components/Page';
import { formatTime } from '../lib/format';
import { extractionRequest } from '../state/extraction';

const TURN_ON =
  'Turn decision extraction on for this tenant? From now on, comments of merged pull requests and labeled tickets that read like a decision are sent to a language model. Tell the people who write them first.';
const TURN_OFF = 'Turn decision extraction off for this tenant? Nothing more is sent. The proposals already in the inbox stay there for review.';

const CHANGED_FIRST: Report = { tone: 'error', title: 'The setting was not changed.', body: 'Reload the page and try again.' };

/**
 * One button and one confirmation. Every person sees the button and the server decides, because no route says what role
 * a person holds (ADR-0110). The policy is read again right before the write, so the other settings go back as they are
 * now and not as they were when the page opened.
 */
function ChangeAction({ on, changed, report }: { on: boolean; changed(policy: LLMPolicy): void; report(report: Report): void }) {
  const [asking, setAsking] = useState(false);
  const { actions, cancel } = useActionsFocus(!asking);
  const label = on ? 'Turn extraction off' : 'Turn extraction on';

  if (asking) {
    return (
      <Confirm
        label={label}
        question={on ? TURN_OFF : TURN_ON}
        button={label}
        busy={on ? 'Turning off' : 'Turning on'}
        variant={on ? 'danger' : 'primary'}
        send={async () => changed(await calls.setLLMPolicy(extractionRequest(await calls.llmPolicy(), !on)))}
        success={
          on
            ? { tone: 'info', title: 'Decision extraction is off.', body: 'The action log records that you turned it off.' }
            : { tone: 'info', title: 'Decision extraction is on.', body: 'The action log records that you turned it on.' }
        }
        stale={CHANGED_FIRST}
        report={(next) => {
          setAsking(false);
          report(next);
        }}
        onCancel={() => {
          cancel();
          setAsking(false);
        }}
      />
    );
  }
  return (
    <div className="p-queue-actions" ref={actions}>
      <button type="button" className={on ? 'p-btn p-btn-secondary p-btn-sm' : 'p-btn p-btn-primary p-btn-sm'} onClick={() => setAsking(true)}>
        <Power size={16} weight="regular" aria-hidden="true" />
        <span>{label}</span>
      </button>
    </div>
  );
}

/**
 * Whether the tenant lets ipso read what people wrote and send it to a model (ADR-0222). Every role may read it, so a
 * person who comments on pull requests can see whether the comments are read. Only an admin may change it.
 */
export function ExtractionView() {
  const loaded = useResource((signal) => calls.llmPolicy(signal), []);
  const [stored, setStored] = useState<LLMPolicy | null>(null);
  const [notice, setNotice] = useState<Report | null>(null);
  const noticeRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (notice) noticeRef.current?.focus();
  }, [notice]);

  const policy = stored ?? (loaded.status === 'ready' ? loaded.data : null);
  const on = policy?.allow_decision_extraction === true;

  return (
    <Page
      title="Decision extraction"
      intro="Whether ipso reads merged pull requests and tickets to propose decisions. It is off until an admin of your tenant turns it on."
    >
      {notice ? (
        <Notice ref={noticeRef} tabIndex={-1} className="queue-notice" tone={notice.tone} title={notice.title}>
          {notice.body}
        </Notice>
      ) : null}
      {loaded.status === 'loading' ? <Loading what="the setting" variant="stack" /> : null}
      {loaded.status === 'error' ? <ErrorNotice error={loaded.error} onRetry={loaded.reload} /> : null}
      {policy ? (
        <>
          <section className="p-queue-item" aria-labelledby="extraction-setting">
            <div className="p-queue-head">
              <h2 id="extraction-setting" className="p-queue-title">
                This tenant
              </h2>
              <span className={on ? 'state-label' : 'state-label state-none'}>{on ? 'On' : 'Off'}</span>
            </div>
            <p>
              {on
                ? 'Comments of merged pull requests and labeled tickets that read like a decision are sent to a language model.'
                : 'No pull request comment and no ticket is sent to a language model to find decisions.'}
            </p>
            {policy.updated_at ? <p className="muted">Model settings last changed {formatTime(policy.updated_at)}.</p> : null}
            <ChangeAction on={on} changed={setStored} report={setNotice} />
          </section>
          <section className="p-section" aria-labelledby="extraction-what">
            <div className="p-section-head">
              <h2 id="extraction-what" className="p-section-title">
                What happens when it is on
              </h2>
            </div>
            <ul>
              <li>ipso reads the description, comments and reviews of a pull request after it is merged, and the tickets a connected tracker labels as decisions.</li>
              <li>Only text that reads like a decision is sent. On a pull request, its author must be able to write to the repository.</li>
              <li>Secrets, email addresses and mentions are removed first. Names written in plain text are not.</li>
              <li>The answer becomes a pending proposal in the inbox. A person approves or rejects it.</li>
              <li>The person who runs ipso chooses the model. Without one, nothing is sent even when this is on.</li>
            </ul>
            <p className="muted">This setting covers extraction only. Drafting help, checks that ask a model and premise probes have their own rules.</p>
          </section>
        </>
      ) : null}
    </Page>
  );
}
