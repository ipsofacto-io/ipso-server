import { ArrowLeft } from '@phosphor-icons/react';
import { useId, useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router';

import { calls } from '../api/calls';
import { useResource, useWrite } from '../api/hooks';
import type { Decision, GrandfatherRequest, SupersessionRequest } from '../api/types';
import { DecisionPicker, loadAllDecisions } from '../components/DecisionPicker';
import { ErrorNotice } from '../components/ErrorNotice';
import { LinkButton } from '../components/LinkButton';
import { Loading } from '../components/Loading';
import { Notice } from '../components/Notice';
import { Page } from '../components/Page';
import { useFocusOnMount } from '../components/useFocusOnMount';
import { fieldToTime, formatTime, nowForField, shortId } from '../lib/format';
import { asString } from '../lib/json';
import { decisionPath } from '../state/decision';
import { checkSupersession, fieldMillis, grandfatherRequest, supersessionRequest, type SupersessionForm, type Terms } from '../state/writes';

const TITLE = 'Record a supersession';
const SUPERSESSION_CONFLICT =
  'The old decision needs a version in force that started by then, the new one must be in force at that time, and neither may already be superseded. Check both decisions and the time.';
const TERMS_CONFLICT =
  'The new decision may already have grandfather terms, and a decision has one set. A recorded set cannot be changed.';

const TERMS: { value: Terms; label: string }[] = [
  { value: 'none', label: 'None. Code that breaks the new decision fails as soon as it starts.' },
  { value: 'baseline', label: 'A baseline with no end. Violations in a recorded baseline are tolerated until they are fixed.' },
  { value: 'deadline', label: 'A deadline. Violations in a recorded baseline are tolerated until the date below.' },
];

// A time from the address is taken only when it is still to come, which is the only case an offer sends one
// (ADR-0177). A link cannot put a time in the past into the form.
function blank(from: string, to: string, at = ''): SupersessionForm {
  return { fromId: from, toId: to, effectiveAt: fieldMillis(at) > Date.now() ? at : nowForField(), terms: 'none', deadline: '' };
}

function nameOf(decisions: readonly Decision[], id: string): string {
  const found = decisions.find((decision) => decision.id === id);
  return (found && (asString(found.body.title) ?? asString(found.body.slug))) ?? `decision ${shortId(id)}`;
}

function TimeField({
  label,
  value,
  onChange,
  hint,
  error,
}: {
  label: string;
  value: string;
  onChange(value: string): void;
  hint?: string;
  error?: string;
}) {
  const id = useId();
  const describedBy = error ? `${id}-err` : hint ? `${id}-hint` : undefined;
  return (
    <div className={error ? 'p-field p-field-invalid' : 'p-field'}>
      <label className="p-field-label" htmlFor={id}>
        {label}
      </label>
      <input
        id={id}
        type="datetime-local"
        className="p-input p-input-mono"
        value={value}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy}
        onChange={(event) => onChange(event.target.value)}
      />
      {error ? (
        <div id={`${id}-err`} className="p-field-error">
          {error}
        </div>
      ) : hint ? (
        <div id={`${id}-hint`} className="p-field-hint">
          {hint}
        </div>
      ) : null}
    </div>
  );
}

/**
 * A new decision replaces an old one from an instant (ADR-0052). Recording it closes the old decision at that
 * instant, and the new decision may carry grandfather terms. The supersession is sent first, so a refusal of it
 * writes nothing. When the terms are refused after it was recorded, the page says so and sends only the terms
 * again, because the supersession cannot be recorded twice.
 */
export function RecordSupersessionView() {
  const [params] = useSearchParams();
  const decisions = useResource((signal) => loadAllDecisions(signal), []);
  const supersession = useWrite((request: SupersessionRequest) => calls.recordSupersession(request));
  const terms = useWrite((to: string, request: GrandfatherRequest) => calls.recordGrandfatherPeriod(to, request));
  const [form, setForm] = useState<SupersessionForm>(() =>
    blank(params.get('from') ?? '', params.get('to') ?? '', params.get('at') ?? ''),
  );
  const [tried, setTried] = useState(false);
  const done = useFocusOnMount<HTMLDivElement>();

  const errors = checkSupersession(form);
  const shown = tried ? errors : {};
  const set = <K extends keyof SupersessionForm>(key: K, value: SupersessionForm[K]) =>
    setForm((current) => ({ ...current, [key]: value }));

  const recorded = supersession.status === 'done';
  const sending = supersession.status === 'sending' || terms.status === 'sending';
  const finished = recorded && (form.terms === 'none' || terms.status === 'done');

  async function submit(event: FormEvent) {
    event.preventDefault();
    setTried(true);
    if (Object.keys(errors).length > 0) return;
    if (!recorded) {
      const outcome = await supersession.run(supersessionRequest(form));
      if (outcome.status !== 'done') return;
    }
    const request = grandfatherRequest(form);
    if (request) await terms.run(form.toId, request);
  }

  function again() {
    setForm(blank('', ''));
    setTried(false);
    supersession.reset();
    terms.reset();
  }

  if (finished && supersession.status === 'done') {
    const all = decisions.status === 'ready' ? decisions.data : [];
    const { effective_at: at } = supersession.result;
    return (
      <Page title={TITLE}>
        <div ref={done} tabIndex={-1}>
          <Notice title="Supersession recorded.">
            <p>
              {nameOf(all, form.fromId)} is superseded by {nameOf(all, form.toId)} from {formatTime(at)}.
            </p>
            <p>
              {form.terms === 'none' ? 'No grandfather terms were recorded.' : null}
              {form.terms === 'baseline' ? 'Grandfather terms were recorded with no end.' : null}
              {form.terms === 'deadline'
                ? `Grandfather terms were recorded until ${formatTime(fieldToTime(form.deadline))}.`
                : null}
            </p>
            {form.terms === 'none' ? null : (
              <p>The terms apply to the baseline of each repository, which is recorded from the new decision.</p>
            )}
          </Notice>
        </div>
        <div className="p-form-actions">
          <LinkButton to={decisionPath(form.toId)} variant="primary">
            Open the new decision
          </LinkButton>
          {form.terms === 'none' ? null : (
            <LinkButton to={`/baselines/new?decision=${encodeURIComponent(form.toId)}`}>Record a baseline</LinkButton>
          )}
          <LinkButton to={decisionPath(form.fromId)}>Open the old decision</LinkButton>
          <button type="button" className="p-btn p-btn-secondary" onClick={again}>
            Record another
          </button>
        </div>
      </Page>
    );
  }

  const locked = sending || recorded;
  return (
    <Page
      title={TITLE}
      intro="A new decision replaces an old one from a time. The old decision stops being in force at that instant."
      actions={
        <LinkButton to="/decisions" variant="ghost" size="sm">
          <ArrowLeft size={16} weight="regular" aria-hidden="true" />
          All decisions
        </LinkButton>
      }
    >
      {decisions.status === 'loading' ? <Loading what="decisions" variant="stack" /> : null}
      {decisions.status === 'error' ? <ErrorNotice error={decisions.error} onRetry={decisions.reload} /> : null}
      {decisions.status === 'ready' ? (
        <form className="p-form" onSubmit={submit} noValidate>
          <fieldset className="p-form-section" disabled={locked}>
            <legend className="p-form-legend">The two decisions</legend>
            <div className="p-form-grid">
              <DecisionPicker
                label="Decision that ends"
                decisions={decisions.data}
                value={form.fromId}
                error={shown.fromId}
                onChange={(value) => set('fromId', value)}
              />
              <DecisionPicker
                label="Decision that replaces it"
                decisions={decisions.data}
                value={form.toId}
                error={shown.toId}
                onChange={(value) => set('toId', value)}
              />
            </div>
            <TimeField
              label="From"
              value={form.effectiveAt}
              error={shown.effectiveAt}
              hint="In UTC, to the minute. The new decision must be in force then."
              onChange={(value) => set('effectiveAt', value)}
            />
          </fieldset>

          <fieldset className="p-form-section" disabled={locked}>
            <legend className="p-form-legend">Code that already breaks the new decision</legend>
            <div className="p-stack-sm">
              {TERMS.map((option) => (
                <label key={option.value} className="p-checkbox-row">
                  <input
                    type="radio"
                    name="terms"
                    value={option.value}
                    checked={form.terms === option.value}
                    onChange={() => set('terms', option.value)}
                  />
                  <span>{option.label}</span>
                </label>
              ))}
            </div>
            {form.terms === 'deadline' ? (
              <TimeField
                label="Deadline"
                value={form.deadline}
                error={shown.deadline}
                hint="In UTC, to the minute. It comes after the supersession starts."
                onChange={(value) => set('deadline', value)}
              />
            ) : null}
            <p className="p-field-hint">
              These terms say how long a recorded baseline counts, and a decision has one set. The baseline of each
              repository is recorded afterwards, from the decision.
            </p>
          </fieldset>

          {supersession.status === 'failed' ? (
            <ErrorNotice
              error={supersession.error}
              conflict={SUPERSESSION_CONFLICT}
              invalid="Check both decisions and the time."
            />
          ) : null}
          {recorded ? (
            <Notice tone="error" title="The supersession is recorded, but the grandfather terms are not.">
              <p>Send the terms again. The supersession is not sent twice.</p>
            </Notice>
          ) : null}
          {terms.status === 'failed' ? (
            <ErrorNotice error={terms.error} conflict={TERMS_CONFLICT} invalid="Check the deadline." />
          ) : null}

          {recorded ? null : (
            <Notice tone="info">
              <p>
                <strong>This cannot be undone from the app.</strong> The old decision stops being in force at that time,
                and no route removes a recorded supersession.
              </p>
            </Notice>
          )}

          <div className="p-form-actions">
            {recorded ? (
              <LinkButton to={decisionPath(form.toId)} variant="ghost">
                Leave without the terms
              </LinkButton>
            ) : (
              <LinkButton to="/decisions" variant="ghost">
                <ArrowLeft size={16} weight="regular" aria-hidden="true" />
                Cancel
              </LinkButton>
            )}
            <div className="p-form-actions-right">
              <button type="submit" className="p-btn p-btn-primary" disabled={sending}>
                {sending
                  ? 'Recording'
                  : recorded
                    ? 'Record the grandfather terms'
                    : 'Record the supersession'}
              </button>
            </div>
          </div>
        </form>
      ) : null}
    </Page>
  );
}
