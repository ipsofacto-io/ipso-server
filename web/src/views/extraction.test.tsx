import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { FixtureReply } from '../../fixtures/server.ts';
import { NOW, renderApp, stubFetch } from '../test/render';

const READ = 'GET /v1/llm-policy';
const WRITE = 'PUT /v1/llm-policy';

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(NOW);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  document.title = '';
});

const user = () => userEvent.setup({ advanceTimers: () => {} });
const reply = (status: number, body: unknown): FixtureReply => ({ status, headers: {}, body });
const setting = () => within(screen.getByRole('region', { name: 'This tenant' }));
const puts = (stub: ReturnType<typeof stubFetch>) => stub.sent.filter((sent) => sent.method === 'PUT');
const settings = (over: Record<string, unknown> = {}) => ({
  allow_authoring_assist: false,
  allow_check_eval: false,
  allow_agent_proposal_relations: false,
  allow_decision_extraction: false,
  advisory_repositories: [],
  ...over,
});

describe('the decision extraction page', () => {
  it('is in the menu and says that the setting is off for a tenant that never chose', async () => {
    stubFetch();
    renderApp('/extraction');
    expect(await screen.findByText('Off')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Decision extraction', level: 1 })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Decision extraction' })).toHaveAttribute('href', '/extraction');
    expect(setting().getByText('No pull request comment and no ticket is sent to a language model to find decisions.')).toBeInTheDocument();
    expect(screen.queryByText(/last changed/)).not.toBeInTheDocument();
  });

  it('asks before it turns extraction on, and sends nothing when the person cancels', async () => {
    const stub = stubFetch();
    const u = user();
    renderApp('/extraction');
    await u.click(await screen.findByRole('button', { name: 'Turn extraction on' }));
    expect(screen.getByText(/Tell the people who write them first/)).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(puts(stub)).toHaveLength(0);
    expect(screen.getByRole('button', { name: 'Turn extraction on' })).toHaveFocus();
  });

  it('turns extraction on, then off, and says each in a notice that takes the focus', async () => {
    const stub = stubFetch();
    const u = user();
    renderApp('/extraction');
    await u.click(await screen.findByRole('button', { name: 'Turn extraction on' }));
    await u.click(screen.getByRole('button', { name: 'Turn extraction on' }));
    expect(await screen.findByText('Decision extraction is on.')).toBeInTheDocument();
    expect(setting().getByText('On')).toBeInTheDocument();
    expect(setting().getByText('Model settings last changed 2026-11-07 12:00 UTC.')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText('Decision extraction is on.').closest('[role="status"]')).toHaveFocus());

    await u.click(screen.getByRole('button', { name: 'Turn extraction off' }));
    expect(screen.getByText(/The proposals already in the inbox stay there/)).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Turn extraction off' }));
    expect(await screen.findByText('Decision extraction is off.')).toBeInTheDocument();
    expect(setting().getByText('Off')).toBeInTheDocument();
    expect(puts(stub).map((sent) => JSON.parse(sent.body).allow_decision_extraction)).toEqual([true, false]);
  });

  it('reads the policy again right before the write, so a setting another admin just changed is kept', async () => {
    let reads = 0;
    const stub = stubFetch({
      override: ({ method, url }) => {
        if (method !== 'GET' || url !== '/v1/llm-policy') return undefined;
        reads += 1;
        return reply(200, reads === 1 ? settings() : settings({ allow_check_eval: true, advisory_repositories: ['acme/web'], updated_at: '2026-11-07T11:59:00Z' }));
      },
    });
    const u = user();
    renderApp('/extraction');
    await u.click(await screen.findByRole('button', { name: 'Turn extraction on' }));
    await u.click(screen.getByRole('button', { name: 'Turn extraction on' }));
    await screen.findByText('Decision extraction is on.');
    expect(stub.requests.filter((request) => request === READ || request === WRITE).slice(-2)).toEqual([READ, WRITE]);
    expect(JSON.parse(puts(stub)[0]?.body ?? '')).toEqual(settings({ allow_check_eval: true, allow_decision_extraction: true, advisory_repositories: ['acme/web'] }));
  });

  it('writes nothing when the second read fails', async () => {
    let reads = 0;
    const stub = stubFetch({
      override: ({ method, url }) => {
        if (method !== 'GET' || url !== '/v1/llm-policy') return undefined;
        reads += 1;
        return reads === 1 ? reply(200, settings()) : reply(503, { error: 'timeout' });
      },
    });
    const u = user();
    renderApp('/extraction');
    await u.click(await screen.findByRole('button', { name: 'Turn extraction on' }));
    await u.click(screen.getByRole('button', { name: 'Turn extraction on' }));
    expect(await screen.findByText('The request took too long.')).toBeInTheDocument();
    expect(puts(stub)).toHaveLength(0);
    expect(setting().getByText('Off')).toBeInTheDocument();
  });

  it('tells a person who is not an admin that the role does not allow the change', async () => {
    stubFetch({ override: ({ method }) => (method === 'PUT' ? reply(403, { error: 'forbidden' }) : undefined) });
    const u = user();
    renderApp('/extraction');
    await u.click(await screen.findByRole('button', { name: 'Turn extraction on' }));
    await u.click(screen.getByRole('button', { name: 'Turn extraction on' }));
    expect(await screen.findByText('You do not have a role that allows this.')).toBeInTheDocument();
    expect(screen.getByText('Ask a tenant admin for one.')).toBeInTheDocument();
    expect(setting().getByText('Off')).toBeInTheDocument();
  });

  it('shows no state when the setting could not be read', async () => {
    stubFetch({ override: ({ url }) => (url === '/v1/llm-policy' ? reply(503, { error: 'timeout' }) : undefined) });
    renderApp('/extraction');
    expect(await screen.findByText('The request took too long.')).toBeInTheDocument();
    expect(screen.queryByText('Off')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Turn extraction/ })).not.toBeInTheDocument();
  });
});
