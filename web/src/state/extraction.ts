import type { LLMPolicy } from '../api/types';

/**
 * The body that turns decision extraction on or off (ADR-0222). PUT /v1/llm-policy replaces the whole policy, so the
 * body carries every other setting as the server last said it. `updated_at` is the server's and a request may not
 * name it.
 */
export function extractionRequest(policy: LLMPolicy, on: boolean): LLMPolicy {
  const { updated_at: _updatedAt, ...settings } = policy;
  return { ...settings, allow_decision_extraction: on };
}
