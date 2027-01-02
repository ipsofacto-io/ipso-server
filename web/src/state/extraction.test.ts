import { describe, expect, it } from 'vitest';

import { extractionRequest } from './extraction';

describe('the body that changes decision extraction', () => {
  const policy = {
    allow_authoring_assist: true,
    allow_check_eval: false,
    allow_agent_proposal_relations: true,
    allow_decision_extraction: false,
    advisory_repositories: ['acme/web'],
    updated_at: '2026-11-07T12:00:00Z',
  };

  it('changes the one setting, keeps the others and leaves the time of the server out', () => {
    expect(extractionRequest(policy, true)).toEqual({
      allow_authoring_assist: true,
      allow_check_eval: false,
      allow_agent_proposal_relations: true,
      allow_decision_extraction: true,
      advisory_repositories: ['acme/web'],
    });
    expect(extractionRequest({ ...policy, allow_decision_extraction: true }, false)).toMatchObject({ allow_decision_extraction: false, allow_authoring_assist: true });
  });

  it('does not change the policy it was given', () => {
    extractionRequest(policy, true);
    expect(policy.allow_decision_extraction).toBe(false);
    expect(policy.updated_at).toBe('2026-11-07T12:00:00Z');
  });
});
