import { Link } from 'react-router';

import type { ProposalRelations } from '../api/types';
import { supersessionOfferPath } from '../state/writes';
import { ModelLabel } from './ModelLabel';

const offerNote = 'A model said the new decision replaces this one. Nothing is recorded until you send the supersession form.';

/**
 * Offered after a person approved a draft that a model said replaces a decision in force (ADR-0172, ADR-0177). Each link
 * opens the supersession form filled in and records nothing. A link is built from the decision ids the server stored and
 * returned, never from model text, and a title shows as text. A conflicts or a duplicates hint gets no offer.
 */
export function SupersessionOffer({ relations, decisionId, startsOn }: { relations?: ProposalRelations; decisionId: string; startsOn: string }) {
  const hints = (relations?.decisions ?? []).filter((hint) => hint.relation === 'supersedes');
  if (!relations || hints.length === 0) return null;
  return (
    <section className="relations" aria-label="Replaces a decision in force">
      <p className="relations-title">Replaces a decision in force</p>
      <ul className="relations-list">
        {hints.map((hint) => (
          <li key={hint.decision_id}>
            <Link to={supersessionOfferPath(hint.decision_id, decisionId, startsOn)}>{`Record that it replaces ${hint.title}`}</Link>
          </li>
        ))}
      </ul>
      <dl className="meta">
        <ModelLabel modelID={relations.model_id} promptVersion={relations.prompt_version} />
      </dl>
      <p className="muted">{offerNote}</p>
    </section>
  );
}
