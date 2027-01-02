// The contract of the web app (consumer ipso-web) with the control plane API (ADR-0091). The app's own calls
// (src/api/calls.ts) play against the Pact mock server, one interaction at a time, and write
// ../api/pacts/ipso-web-ipso-server.json. `ci / pact` fails when the committed file differs from what this
// writes, and internal/api/pact_provider_integration_test.go verifies it against the handler on PostgreSQL.
//
// The app authenticates with the session cookie (ADR-0099), so each request names a cookie of the right form
// and the provider test swaps in the value of a session it opened.
import { rmSync } from 'node:fs';
import { resolve } from 'node:path';

import { MatchersV3, PactV4 } from '@pact-foundation/pact';
import { beforeAll, describe, expect, it } from 'vitest';

import { createApi } from '../src/api/client.ts';
import { exportArchivePath, makeCalls } from '../src/api/calls.ts';
import type { Scope } from '../src/api/types.ts';
import { baselineRequest } from '../src/state/baseline.ts';
import { approvalRequest, rejection, type ApprovalForm } from '../src/state/edr.ts';
import { extractionRequest } from '../src/state/extraction.ts';
import { clearance, hostRequest } from '../src/state/premises.ts';
import {
  checkAnswer,
  grandfatherRequest,
  supersessionRequest,
  waiverRequest,
  type SupersessionForm,
  type WaiverForm,
} from '../src/state/writes.ts';

const { arrayContaining, eachLike, fromProviderState, integer, like, nullValue, regex, uuid } = MatchersV3;

const PACT_DIR = resolve(import.meta.dirname, '../../api/pacts');
const PACT_FILE = resolve(PACT_DIR, 'ipso-web-ipso-server.json');

// The provider states. Every row they describe is synthetic (internal/api/main_integration_test.go).
const REGISTRY = 'tenant A holds decisions, scopes, a waiver, and proposals';
const VERDICTS = 'tenant A holds a stored verdict';
const ADVISORY_VERDICTS = 'tenant A holds an advisory verdict';
// A verdict whose digests are all in the baseline recorded for its decision and repository (ADR-0122).
const VERDICT_IN_BASELINE = 'tenant A holds a verdict whose digests are all in the recorded baseline of its decision';
// A verdict that a waiver recorded for its decision covers (ADR-0123).
const VERDICT_WAIVED = 'tenant A holds a verdict that a recorded waiver covers';
// A merged commit whose failing verdict a waiver recorded for its decision covers, read on audit question Q3 (ADR-0124).
const MERGED_COMMIT = 'tenant A holds a merged commit whose verdict a recorded waiver covers';
const VIEWER = 'the session belongs to a viewer of tenant A';
// The relation hints a model wrote about the proposals and the decisions in force (IPSO-159, ADR-0172).
const ANNOTATED = 'tenant A holds proposals that a model related to decisions in force';
// The states of the writes (ADR-0110). A write changes what the provider holds, so each of these states seeds
// its own rows when it is set up and hands their ids back, and the interaction names them with
// fromProviderState. The session is one of a person who may take the action: an approver or a decision owner.
const UNANSWERED = 'tenant A holds drafts that nobody answered, and the session belongs to an approver';
const ANSWERED = 'tenant A holds a draft that was answered, and the session belongs to an approver';
const TO_WAIVE = 'tenant A holds a decision in force and a repository scope, and the session belongs to an approver';
// The states of the answer to a drafted check (ADR-0118). Each seeds a decision and a check drafted for it, and the
// path names both. The session is an approver over the whole tenant, so it covers every scope of the decision.
const CHECK_UNANSWERED = 'tenant A holds a drafted check that nobody answered, and the session belongs to an approver';
const CHECK_ANSWERED = 'tenant A holds a drafted check that was answered, and the session belongs to an approver';
const TO_SUPERSEDE = 'tenant A holds two decisions that nobody superseded, and the session belongs to a decision owner';
// The state of a baseline (ADR-0121). It seeds a decision with its grandfather terms, which a baseline needs first, and the
// session is a decision owner over the whole tenant, so it covers every scope of the decision.
const TO_BASELINE = 'tenant A holds a decision with grandfather terms and no baseline, and the session belongs to a decision owner';

// The states of the premises page (ADR-0119). A reason state seeds a decision that names a premise and a fail recorded the
// way the worker records it, and the cleared one clears it too. The session is a decision owner over the whole tenant, so
// it covers every scope of the decision. The host state seeds a row of the allowlist and the session is an admin's, because
// only an admin may change the allowlist (ADR-0108).
const OPEN_REASON = 'tenant A holds an open review reason, and the session belongs to a decision owner';
const CLEARED_REASON = 'tenant A holds a review reason that was cleared, and the session belongs to a decision owner';
const ALLOWED_HOST = 'tenant A holds an allowed host, and the session belongs to an admin';

// The states of the export (ADR-0115). Each one resets the exports of tenant A and seeds what it names, and the
// session is the admin's: only an admin who is a person takes the export routes (ADR-0108, ADR-0111).
const NO_EXPORT = 'tenant A holds no export, and the session belongs to an admin';
const PENDING_EXPORT = 'tenant A holds a pending export, and the session belongs to an admin';
const READY_EXPORT = 'tenant A holds a ready export, and the session belongs to an admin';
// A synthetic hybrid age public key (ADR-0196), whose private key was thrown away. The provider reads it with the same
// code as ipso-server tenant export.
const AGE_RECIPIENT = 'age1pq1ttev3u0npztf4s8uzmyrwsmdh9fesds3wrmv59ngqxhyq0zmrpgtp099da035csd56n5m4spzl5zgrzxgz4jke0qqr90843g83kyv435jxfkgu00z4fdz7gny3r9jqrr07pwsnym5au8zsyd7p2qvaz2k2d2k9utu50pyx4qp9eeagfxr454c7gas5s4ya4t0wkgarvqhffdjtx2ywt547mha66udppv0q0c3ne39w5kqju6wyk8nrcezxd5jch3lfft895mrsmyals2dazmh26x65kj5d6pwwqrhsnkvg8fwq5v3gvmweqfly9kltgst936hwz4z4xclwgwxprp8rkmgtggqqgp83s5w42zfhqzlpf4z0ze30nlwql6v4ex38q9p6tzqpfaqsc5lj8k63ma4r5ptz52589lhn2rdsg6m26rnmq48hpp0cq45jedycgpcwq9hs4muzq3vg53k830zfqg0cg8uv9jfhkvw766s58wzf4amkqw6nccct0z303nq0fyyksumvg43apgrmmeca2evumg72598vgv3r2zaxvssvhtdvyw55xvtggrx6vtjt3nhgurqn3ggf40k5y09kn6jje88m0hnyjagazdhss6tmrm3p4eedvnez67avgcsycpqqzzj7umf20900888wg3wayj6e4vxjmuhr6r4jk24dzv44s3e7dcm6gxq0nygyhmyvathqum8xrnsf83edy3kc8cffja4mzavhytup8xear53s5mqknmpjzlwksnd0jsgsfkxrf75wcfxu4qffyv8aw982gqkwhy9yhu8f70j2kr0nd48k5rk3kdgtr6w62q0zvnagvj86hdnryt6h8q8s34ffre58av0kkw2zpz7c0964ysqrqzz4kt4424jd52p0zlp5yvtv3uu8lh2z66qv4aw7fhkevgrpthm565fue0wl9rjvtd9ft30fwprrsxgqf0tf95vqypyu6rfndvzt7h06zx59ex2kh7qfu2rfqs6n2cenwdhtjvykg6vajyfye6lh5cxysnfn5v7s8qlkyslj5csh0s5zz8rrcxas3q3jvsrlau2ujqzdz5vuawc28xqssx52qf0hccral4zjhfd8zksqzz325esdsyeaukwntnqxthyu60jjkynu3mgr6kj4kzafa7j7xzyyn9rfkceka9sxp9cswa24v0jsvpvtekhgl8cj0yrjq6lz9uy5a8u2nzn8epe8afswcu2vwfeagh8t2hth0fync7pw0p6fzt8qjrn2p2ddwx4r7jqxvhgqg3uwctdv8u2ppc2xkhxprdlzd49ypqgelmsshhvx89ce0jxgde0yegk274td6pkzrfmyu8lap4r2eku0afx30pja8ffdf63c3fp4uuz9de43p0vlevculrw943ta9g3hyurst84s4vrwm2yu2lrl5xfarr3tqe4rv5sk2v73y2ehxryuzmnase23lj0wy5qudenquht66kh22py6hfh8zusxd44agkwfrc4tnyt2ql3g99ef5jgrayqu9kxr9eg0h3x57zl35xlwdvruy8zqff5uh6x58yqu28f6zxxmzn0jhzttglsak8z0yswgkgk2hhh5fkvtqre295z9vayn7qupd99e45jcl0y2n3yjn4fpsj3fur89mlqhjxg28dle4ujm3cqpgmrzs4kcazczhg5fy0wyrge92p42r7s3hrc0q0r4y6cn5vn62g83nv2jspm324dwyh89w8mz5ukqehd33jsyxwwud6g6a6wmy6f7lvntn2yuphn9dp4lm2g39pk8fe5rx9wg5auupqj3xtk0gjqjv9ns8y8zcn9qsqwfs22y55uj9hs8zekaevltppjpm6kw5hy74qjudwp4nz0zp0yswqh2v7szzn3f3vk56trh537h6v3p4tymxy76qtvwltrndhrg9rrg9x';
const EXPORT = '0194f2a0-0000-7000-8000-000000000a01';

// The states of the invitations (ADR-0127). Each one clears the open invitations of tenant A first, because the list and
// the cap of 1000 read them, and then seeds what it names. The session is the admin's: only an admin who is a person
// takes the invitation routes (ADR-0108).
const NO_INVITATION = 'tenant A holds no open invitation, and the session belongs to an admin';
const ONE_INVITATION = 'tenant A holds one open invitation, and the session belongs to an admin';
const FULL_INVITATIONS = 'tenant A holds 1000 open invitations, and the session belongs to an admin';
const INVITATION = '0194f2a0-0000-7000-8000-000000000b01';
// An id that no state seeds, so a revoke of it is a 404.
const NO_SUCH_INVITATION = '0194f2a0-0000-7000-8000-000000000bff';

const COOKIE_NAME = '__Host-ipso-session';
const COOKIE_EXAMPLE = `${COOKIE_NAME}=${'A'.repeat(43)}`;
const cookie = regex(`^${COOKIE_NAME}=[A-Za-z0-9_-]{43}$`, COOKIE_EXAMPLE);

// Written out, because the Timestamp matcher uses a look-ahead, which the matching engine of the FFI lacks.
const RFC3339 = '^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d+)?(Z|[+-]\\d{2}:\\d{2})$';
const timestamp = (example: string) => regex(RFC3339, example);
const sha256 = (example: string) => regex('^[0-9a-f]{64}$', example);

const VALID = '2026-06-01T00:00:00Z';
const KNOWN = '2026-11-01T00:00:00Z';
// A time after every row the provider seeds, so an audit question reads all of them.
const LATER = '2099-01-01T00:00:00Z';
// A commit that no stored run names, and the commit of the one run that the merged-commit state seeds (ADR-0124).
const UNKNOWN_COMMIT = '0123456789abcdef0123456789abcdef01234567';
const MERGED_SHA = 'efefefefefefefefefefefefefefefefefefefef';

const decision = {
  id: uuid(),
  version: integer(1),
  body: like({ slug: 'use-tls', title: 'use-tls' }),
};
const decisionPage = {
  valid: timestamp(VALID),
  known: timestamp(KNOWN),
  decisions: eachLike(decision),
};

const pact = new PactV4({ consumer: 'ipso-web', provider: 'ipso-server', dir: PACT_DIR, logLevel: 'warn' });

type Calls = ReturnType<typeof makeCalls>;

/** A path is a string, or one the provider state fills in: the id of a row the state seeded. */
type Path = string | ReturnType<typeof fromProviderState<string>>;

interface Interaction {
  description: string;
  state?: string;
  /** GET unless it says otherwise. */
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE';
  path: Path;
  query?: Record<string, string>;
  /** The JSON a write sends. The request then names its content type, as the app's own calls do. */
  requestBody?: unknown;
  /** Whether the request carries the session cookie. Only the 401 interaction does not. */
  session?: boolean;
  status: number;
  headers?: Record<string, unknown>;
  /** The JSON the server answers with. A 204 has none, and the interaction then leaves it out. */
  body?: unknown;
}

/** Plays one interaction: `run` makes the app's own call against the mock server. */
async function interact(spec: Interaction, run: (calls: Calls) => Promise<void>): Promise<void> {
  const session = spec.session ?? true;
  let builder = pact.addInteraction();
  if (spec.state) builder = builder.given(spec.state);
  await builder
    .uponReceiving(spec.description)
    .withRequest(spec.method ?? 'GET', spec.path, (request) => {
      if (spec.query) request.query(spec.query);
      request.headers({
        Accept: 'application/json',
        ...(spec.requestBody === undefined ? {} : { 'Content-Type': 'application/json' }),
        ...(session ? { Cookie: cookie } : {}),
      });
      if (spec.requestBody !== undefined) request.jsonBody(spec.requestBody);
    })
    .willRespondWith(spec.status, (response) => {
      response.headers({ 'Content-Type': 'application/json', ...spec.headers });
      if (spec.body !== undefined) response.jsonBody(spec.body);
    })
    .executeTest(async (server) => {
      const api = createApi({ base: server.url, headers: session ? { Cookie: COOKIE_EXAMPLE } : {} });
      await run(makeCalls(api));
    });
}

beforeAll(() => {
  // The file is written from nothing on every run, so a removed interaction leaves no trace.
  rmSync(PACT_FILE, { force: true });
});

describe('the web app and the control plane API', () => {
  it('is refused without a session', async () => {
    await interact(
      {
        description: 'a request without a session',
        path: '/v1/decisions',
        query: { limit: '50' },
        session: false,
        status: 401,
        headers: { 'WWW-Authenticate': regex('^Bearer realm="ipso"$', 'Bearer realm="ipso"') },
        body: { error: 'unauthorized' },
      },
      async (calls) => {
        await expect(calls.listDecisions({ limit: 50 })).rejects.toMatchObject({ status: 401, code: 'unauthorized' });
      },
    );
  });

  it('is refused by the role policy', async () => {
    await interact(
      {
        description: 'a request for an audit answer from a viewer',
        state: VIEWER,
        path: '/v1/audit/decisions',
        query: { repo: 'acme/api', valid: VALID, known: LATER },
        status: 403,
        body: { error: 'forbidden' },
      },
      async (calls) => {
        await expect(calls.auditDecisions({ repo: 'acme/api', valid: VALID, known: LATER })).rejects.toMatchObject({ status: 403, code: 'forbidden' });
      },
    );
  });

  it('lists the decisions in force', async () => {
    await interact(
      { description: 'a request for the decisions in force', state: REGISTRY, path: '/v1/decisions', query: { limit: '50' }, status: 200, body: decisionPage },
      async (calls) => {
        const page = await calls.listDecisions({ limit: 50 });
        expect(page.decisions[0]?.body).toMatchObject({ slug: 'use-tls' });
      },
    );
  });

  it('lists the decisions in force at a time', async () => {
    await interact(
      {
        description: 'a request for the decisions in force at a time',
        state: REGISTRY,
        path: '/v1/decisions',
        query: { valid: VALID, known: LATER, limit: '50' },
        status: 200,
        body: decisionPage,
      },
      async (calls) => {
        expect((await calls.listDecisions({ valid: VALID, known: LATER, limit: 50 })).decisions).not.toHaveLength(0);
      },
    );
  });

  it('reads the decisions a registry id names', async () => {
    await interact(
      { description: 'a request for the decision a registry id names', state: REGISTRY, path: '/v1/decisions/00000000-0000-7000-8000-000000000001', status: 200, body: decisionPage },
      async (calls) => {
        expect((await calls.getDecision('00000000-0000-7000-8000-000000000001')).decisions).toHaveLength(1);
      },
    );
  });

  it('reads the decisions a slug names', async () => {
    await interact(
      { description: 'a request for the decisions a slug names', state: REGISTRY, path: '/v1/decisions/use-tls', status: 200, body: decisionPage },
      async (calls) => {
        expect((await calls.getDecision('use-tls')).decisions).not.toHaveLength(0);
      },
    );
  });

  it('lists the scope tree', async () => {
    await interact(
      {
        description: 'a request for the scope tree',
        state: REGISTRY,
        path: '/v1/scopes',
        query: { limit: '100' },
        status: 200,
        body: {
          known: timestamp(KNOWN),
          scopes: arrayContaining(
            { id: uuid(), parent_id: nullValue(), kind: 'org', selector: like('acme') },
            { id: uuid(), parent_id: uuid(), kind: like('repo'), selector: like('acme/api') },
          ),
        },
      },
      async (calls) => {
        expect((await calls.listScopes({ limit: 100 })).scopes.length).toBeGreaterThan(1);
      },
    );
  });

  it('lists the waivers in force', async () => {
    await interact(
      {
        description: 'a request for the waivers in force',
        state: REGISTRY,
        path: '/v1/waivers',
        query: { valid: VALID, limit: '50' },
        status: 200,
        body: {
          valid: timestamp(VALID),
          known: timestamp(KNOWN),
          waivers: eachLike({
            id: uuid(),
            decision_id: uuid(),
            scope_id: uuid(),
            ticket_ref: like('OPS-1'),
            valid_from: timestamp('2026-05-01T00:00:00Z'),
            expires_at: timestamp('2026-06-10T00:00:00Z'),
          }),
        },
      },
      async (calls) => {
        expect((await calls.listWaivers({ valid: VALID, limit: 50 })).waivers[0]?.ticket_ref).toBe('OPS-1');
      },
    );
  });

  it('lists the proposals from pull requests', async () => {
    await interact(
      {
        description: 'a request for the proposals from pull requests',
        state: REGISTRY,
        path: '/v1/proposals',
        query: { limit: '25' },
        status: 200,
        body: {
          proposals: eachLike({
            id: uuid(),
            kind: 'decision',
            origin: 'llm',
            status: 'pending',
            trust_level: 'untrusted',
            payload: like({ title: 'Use Postgres' }),
            confidence: like(0.8),
            model_id: like('m'),
            prompt_version: like('p'),
            repo: like('acme/api'),
            pr_number: integer(8),
            source_url: regex('^https://github\\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/[0-9]+(#[A-Za-z0-9_-]+)?$', 'https://github.com/acme/api/pull/8'),
            captured_at: timestamp(KNOWN),
          }),
        },
      },
      async (calls) => {
        expect((await calls.listProposals({ limit: 25 })).proposals).toHaveLength(1);
      },
    );
  });

  it('lists the proposals from coding agents', async () => {
    await interact(
      {
        description: 'a request for the proposals from coding agents',
        state: REGISTRY,
        path: '/v1/agent-proposals',
        query: { limit: '25' },
        status: 200,
        body: {
          agent_proposals: eachLike({
            id: uuid(),
            principal_id: uuid(),
            status: 'pending',
            payload: like({ title: 'Pin API versions' }),
            captured_at: timestamp(KNOWN),
          }),
        },
      },
      async (calls) => {
        expect((await calls.listAgentProposals({ limit: 25 })).agent_proposals).toHaveLength(1);
      },
    );
  });

  // A hint names a decision the server sent the model, by id, and one of three relations; it never changes the proposal.
  const relations = {
    model_id: like('relation-model'),
    prompt_version: like('proposal-relation-v1'),
    decisions: eachLike({
      decision_id: uuid(),
      decision_version: integer(1),
      title: like('Use TLS'),
      relation: regex('^(duplicates|supersedes|conflicts)$', 'supersedes'),
    }),
  };

  it('lists a proposal from a pull request with the relations a model found', async () => {
    await interact(
      {
        description: 'a request for the proposals from pull requests, one of them related to a decision in force',
        state: ANNOTATED,
        path: '/v1/proposals',
        query: { limit: '25' },
        status: 200,
        body: {
          proposals: arrayContaining({
            id: uuid(),
            kind: 'decision',
            origin: 'llm',
            status: 'pending',
            trust_level: 'untrusted',
            payload: like({ title: 'Use Postgres' }),
            confidence: like(0.8),
            model_id: like('m'),
            prompt_version: like('p'),
            repo: like('acme/api'),
            pr_number: integer(8),
            source_url: regex('^https://github\\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/[0-9]+(#[A-Za-z0-9_-]+)?$', 'https://github.com/acme/api/pull/8'),
            captured_at: timestamp(KNOWN),
            relations,
          }),
        },
      },
      async (calls) => {
        const related = (await calls.listProposals({ limit: 25 })).proposals.find((proposal) => proposal.relations);
        expect(related?.relations?.decisions[0]?.relation).toBe('supersedes');
      },
    );
  });

  it('lists a proposal from a coding agent with the relations a model found', async () => {
    await interact(
      {
        description: 'a request for the proposals from coding agents, one of them related to a decision in force',
        state: ANNOTATED,
        path: '/v1/agent-proposals',
        query: { limit: '25' },
        status: 200,
        body: {
          agent_proposals: arrayContaining({
            id: uuid(),
            principal_id: uuid(),
            status: 'pending',
            payload: like({ title: 'Require TLS 1.3' }),
            captured_at: timestamp(KNOWN),
            relations,
          }),
        },
      },
      async (calls) => {
        const related = (await calls.listAgentProposals({ limit: 25 })).agent_proposals.find((proposal) => proposal.relations);
        expect(related?.relations?.decisions[0]?.decision_version).toBe(1);
      },
    );
  });

  it('lists the drafted checks', async () => {
    await interact(
      {
        description: 'a request for the drafted checks',
        state: REGISTRY,
        path: '/v1/check-proposals',
        query: { limit: '25' },
        status: 200,
        body: {
          check_proposals: eachLike({
            id: uuid(),
            status: 'pending',
            decision_id: uuid(),
            decision_version: integer(1),
            engine: 'opa',
            target: 'agent-edit',
            spec: like({}),
            rego: like('package p'),
            fixtures: eachLike({}),
            repaired: like(false),
            model_id: like('m'),
            prompt_version: like('p'),
            captured_at: timestamp(KNOWN),
          }),
        },
      },
      async (calls) => {
        expect((await calls.listCheckProposals({ limit: 25 })).check_proposals).toHaveLength(1);
      },
    );
  });

  // One stored verdict as the list answers it. The baseline reading is null when the run sent no digest (ADR-0122), and
  // the waiver reading is null for a pass and an error (ADR-0123).
  const storedVerdict = (reading: unknown, waiver: unknown) => ({
    id: uuid(),
    upload_id: uuid(),
    decision_id: like('01M5QJ0V9EVXKR4C89XNBNT5GG'),
    slug: like('use-tls'),
    check_index: integer(0),
    mode: like('block'),
    result: like('fail'),
    violations: integer(2),
    baseline: reading,
    waiver,
    repo: like('acme/api'),
    sha: like('abababababababababababababababababababab'),
    ref: like('refs/heads/main'),
    event: like('push'),
    workflow_ref: like('acme/api/.github/workflows/ci.yml@refs/heads/main'),
    run_id: integer(1001),
    run_attempt: integer(1),
    run_url: like('https://github.com/acme/api/actions/runs/1001'),
    check: like('plan'),
    source_kind: like('change'),
    env: like('prod'),
    ipso_version: like('0.5.0'),
    evaluated_at: timestamp(VALID),
    recorded_at: timestamp(KNOWN),
    build_sha256: sha256('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'),
    sarif_sha256: sha256('fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210'),
    evidence: like({ plan_sha256: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' }),
  });

  it('lists the stored verdicts of a decision', async () => {
    await interact(
      {
        description: 'a request for the stored verdicts of a decision',
        state: VERDICTS,
        path: '/v1/verdicts',
        query: { decision: '01M5QJ0V9EVXKR4C89XNBNT5GG', limit: '20' },
        status: 200,
        body: { known: timestamp(KNOWN), verdicts: eachLike(storedVerdict(nullValue(), { result: 'fail', expires_at: nullValue() })) },
      },
      async (calls) => {
        const answer = await calls.listVerdicts({ decision: '01M5QJ0V9EVXKR4C89XNBNT5GG', limit: 20 });
        expect(answer.verdicts[0]?.result).toBe('fail');
        expect(answer.verdicts[0]?.baseline).toBeNull();
        expect(answer.verdicts[0]?.waiver).toEqual({ result: 'fail', expires_at: null });
      },
    );
  });

  it('reads the verdicts of a decision against its recorded baseline', async () => {
    await interact(
      {
        description: 'a request for the stored verdicts of a decision that has a recorded baseline',
        state: VERDICT_IN_BASELINE,
        path: '/v1/verdicts',
        query: { decision: '01M7PACT000000000000000000', limit: '20' },
        status: 200,
        body: {
          known: timestamp(KNOWN),
          verdicts: eachLike(
            storedVerdict({ result: 'waived(baseline)', fingerprints: integer(2), waived: integer(2) }, { result: 'fail', expires_at: nullValue() }),
          ),
        },
      },
      async (calls) => {
        const reading = (await calls.listVerdicts({ decision: '01M7PACT000000000000000000', limit: 20 })).verdicts[0]?.baseline;
        expect(reading).toEqual({ result: 'waived(baseline)', fingerprints: 2, waived: 2 });
      },
    );
  });

  it('reads the verdicts of a decision against its recorded waivers', async () => {
    await interact(
      {
        description: 'a request for the stored verdicts of a decision that a recorded waiver covers',
        state: VERDICT_WAIVED,
        path: '/v1/verdicts',
        query: { decision: '01M7PACT000000000000000001', limit: '20' },
        status: 200,
        body: {
          known: timestamp(KNOWN),
          verdicts: eachLike(storedVerdict(nullValue(), { result: 'waived', expires_at: timestamp(KNOWN) })),
        },
      },
      async (calls) => {
        const reading = (await calls.listVerdicts({ decision: '01M7PACT000000000000000001', limit: 20 })).verdicts[0]?.waiver;
        expect(reading?.result).toBe('waived');
        expect(typeof reading?.expires_at).toBe('string');
      },
    );
  });

  const advisoryVerdict = () => ({
    id: uuid('0194f2a0-0000-7000-8000-000000000a11'),
    repo: like('acme/api'),
    pull_number: integer(7),
    pull_url: regex('^https://github\\.com/[^/]+/[^/]+/pull/[0-9]+$', 'https://github.com/acme/api/pull/7'),
    head_sha: regex('^[0-9a-f]{40}([0-9a-f]{24})?$', 'abababababababababababababababababababab'),
    base_sha: regex('^[0-9a-f]{40}([0-9a-f]{24})?$', 'cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd'),
    decision_id: uuid('00000000-0000-7000-8000-000000000001'),
    decision_version: integer(1),
    decision_title: like('Use TLS'),
    check_index: integer(0),
    mode: 'advise',
    result: 'advisory',
    assessment: regex('^(complies|deviates|unclear)$', 'deviates'),
    cited: eachLike({
      path: like('ingress/tls.yaml'),
      start_line: integer(4),
      end_line: integer(6),
    }),
    reason: like('Configures TLS 1.1 on the ingress listener.'),
    model_id: like('advisory-model'),
    prompt_version: like('pr-advisory-v2'),
    recorded_at: timestamp(KNOWN),
  });

  it('lists stored advisory verdicts filtered by repository, pull request, and assessment', async () => {
    await interact(
      {
        description: 'a request for the stored advisory verdicts of a pull request',
        state: ADVISORY_VERDICTS,
        path: '/v1/advisory-verdicts',
        query: { repo: 'acme/api', pull_number: '7', assessment: 'deviates', limit: '20' },
        status: 200,
        body: { advisory_verdicts: eachLike(advisoryVerdict()) },
      },
      async (calls) => {
        const answer = await calls.listAdvisoryVerdicts({ repo: 'acme/api', pull_number: 7, assessment: 'deviates', limit: 20 });
        expect(answer.advisory_verdicts[0]?.mode).toBe('advise');
        expect(answer.advisory_verdicts[0]?.result).toBe('advisory');
        expect(answer.advisory_verdicts[0]?.model_id).toBe('advisory-model');
      },
    );
  });

  it('lists stored advisory verdicts for one decision', async () => {
    await interact(
      {
        description: 'a request for the stored advisory verdicts of a decision',
        state: ADVISORY_VERDICTS,
        path: '/v1/advisory-verdicts',
        query: { decision: '00000000-0000-7000-8000-000000000001', limit: '20' },
        status: 200,
        body: { advisory_verdicts: eachLike(advisoryVerdict()) },
      },
      async (calls) => {
        const answer = await calls.listAdvisoryVerdicts({ decision: '00000000-0000-7000-8000-000000000001', limit: 20 });
        expect(answer.advisory_verdicts[0]?.decision_id).toBe('00000000-0000-7000-8000-000000000001');
        expect(answer.advisory_verdicts[0]?.decision_title).toBe('Use TLS');
      },
    );
  });

  it('answers Q1, what applied', async () => {
    await interact(
      {
        description: 'a request for the decisions that applied to a subject',
        state: REGISTRY,
        path: '/v1/audit/decisions',
        query: { repo: 'acme/api', valid: VALID, known: LATER },
        status: 200,
        body: { decisions: eachLike(decision) },
      },
      async (calls) => {
        expect((await calls.auditDecisions({ repo: 'acme/api', valid: VALID, known: LATER })).decisions).not.toHaveLength(0);
      },
    );
  });

  it('answers Q2, what changed', async () => {
    await interact(
      {
        description: 'a request for how the beliefs about a subject changed',
        state: REGISTRY,
        path: '/v1/audit/beliefs',
        query: { repo: 'acme/api', valid: VALID, then: '2000-01-01T00:00:00Z', now: LATER },
        status: 200,
        body: { added: eachLike(decision), removed: [], changed: [] },
      },
      async (calls) => {
        const answer = await calls.auditBeliefs({ repo: 'acme/api', valid: VALID, then: '2000-01-01T00:00:00Z', now: LATER });
        expect(answer.added).not.toHaveLength(0);
        expect(answer.changed).toEqual([]);
      },
    );
  });

  it('answers Q3, at a merge, with a commit that no stored run names as unknown', async () => {
    await interact(
      {
        description: 'a request for the decisions that applied at a merge and the verdicts of a commit that no run reported on',
        state: REGISTRY,
        path: '/v1/audit/merges',
        query: { repo: 'acme/api', sha: UNKNOWN_COMMIT, at: VALID, known: LATER },
        status: 200,
        // Null is unknown and never clean: an empty list would read as nothing failed (ADR-0124).
        body: { decisions: eachLike(decision), verdicts: nullValue() },
      },
      async (calls) => {
        const answer = await calls.auditMerges({ repo: 'acme/api', sha: UNKNOWN_COMMIT, at: VALID, known: LATER });
        expect(answer.decisions).not.toHaveLength(0);
        expect(answer.verdicts).toBeNull();
      },
    );
  });

  it('answers Q3 with the verdicts of the merged commit, read against the recorded waivers', async () => {
    await interact(
      {
        description: 'a request for the decisions that applied at a merge and the verdicts of its commit',
        state: MERGED_COMMIT,
        path: '/v1/audit/merges',
        query: { repo: 'acme/merged', sha: MERGED_SHA, at: VALID, known: LATER },
        status: 200,
        body: {
          decisions: eachLike(decision),
          // The route names no decision, so it also returns the passing verdict of the same run, which has no waiver.
          verdicts: arrayContaining(storedVerdict(nullValue(), { result: 'waived', expires_at: timestamp(KNOWN) })),
        },
      },
      async (calls) => {
        const reading = (await calls.auditMerges({ repo: 'acme/merged', sha: MERGED_SHA, at: VALID, known: LATER })).verdicts?.[0]?.waiver;
        expect(reading?.result).toBe('waived');
        expect(typeof reading?.expires_at).toBe('string');
      },
    );
  });

  it('answers Q4, the supersession chain', async () => {
    await interact(
      {
        description: 'a request for the supersession chain of a decision',
        state: REGISTRY,
        path: '/v1/audit/supersessions/00000000-0000-7000-8000-000000000003',
        query: { known: LATER },
        status: 200,
        body: {
          links: eachLike({ id: uuid(), from: uuid(), to: uuid(), effective_at: timestamp('2026-03-01T00:00:00Z') }),
          versions: arrayContaining(
            { decision_id: uuid(), version: integer(1), valid_from: timestamp('2025-01-01T00:00:00Z'), valid_to: timestamp('2026-03-01T00:00:00Z') },
            { decision_id: uuid(), version: integer(1), valid_from: timestamp('2026-01-01T00:00:00Z'), valid_to: nullValue() },
          ),
        },
      },
      async (calls) => {
        const chain = await calls.auditSupersessions('00000000-0000-7000-8000-000000000003', { known: LATER });
        expect(chain.links).toHaveLength(1);
        expect(chain.versions.map((version) => version.valid_to === null)).toContain(true);
      },
    );
  });

  it('answers Q5, the waivers that end soon', async () => {
    await interact(
      {
        description: 'a request for the waivers that end within 14 days',
        state: REGISTRY,
        path: '/v1/audit/waivers',
        query: { known: LATER, now: VALID },
        status: 200,
        body: {
          waivers: eachLike({
            id: uuid(),
            decision_id: uuid(),
            scope_id: uuid(),
            ticket_ref: like('OPS-1'),
            expires_at: timestamp('2026-06-10T00:00:00Z'),
          }),
        },
      },
      async (calls) => {
        expect((await calls.auditWaivers({ known: LATER, now: VALID })).waivers[0]?.ticket_ref).toBe('OPS-1');
      },
    );
  });
});

// The writes of the web app (IPSO-146, ADR-0110). Each plays the app's own call with the request its own helpers
// build, so the contract holds what a person's click sends and nothing the app would not. The ids a provider
// state seeds are named with fromProviderState, and the values below are only the examples the mock server
// matches. The request never names a tenant, a principal or an approver (ADR-0099).
const SCOPE = '5c9f3b1e-2a7d-4e84-8b6a-1f0d9c2e7a41';
const PROPOSAL = '3d2c6f2e-6b1a-4c6e-9d3b-0a5c1d7e8f90';
const AGENT_PROPOSAL = '9b1d4a7c-0e3f-4a5b-8c2d-6e7f8a9b0c1d';
const DECISION = '7a8b9c0d-1e2f-4a3b-9c4d-5e6f7a8b9c0d';
const FROM = '2b3c4d5e-6f70-4812-93a4-b5c6d7e8f9a0';
const TO = '8c9d0e1f-2a3b-4c4d-8e5f-6a7b8c9d0e1f';
const CHECK_DECISION = '4e5f6a7b-8c9d-4e0f-a1b2-c3d4e5f6a7b8';
const CHECK = '6f7a8b9c-0d1e-4f2a-9b3c-4d5e6f7a8b9c';
const ULID = '01JD8Q3M7K2W9X4Y5Z6A7B8C9D';
const WRITE_FROM = '2026-06-01T00:00:00Z';
// Two fingerprints of a baseline: the SHA-256 of nothing and of "abc". The provider replays them, so they differ.
const FINGERPRINTS = ['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'];

const scopeRef = fromProviderState('${scopeId}', SCOPE);
/** The route of the answer to a drafted check, under the decision the check was drafted for. */
const checkPath = fromProviderState('/v1/decisions/${decisionId}/check-proposals/${checkProposalId}/approval', `/v1/decisions/${CHECK_DECISION}/check-proposals/${CHECK}/approval`);
const date = (example: string) => regex('^\\d{4}-\\d{2}-\\d{2}$', example);

const draft: ApprovalForm = {
  title: 'Secrets come from the vault',
  slug: 'secrets-from-the-vault',
  owner: 'team:platform',
  criticality: 'warning',
  validFrom: '2026-11-08',
  reviewBy: '2027-11-08',
  sourceUrl: 'https://github.com/acme/api/pull/8',
  sourceType: 'pr',
};
const scopeTree: Scope[] = [{ id: SCOPE, parent_id: null, kind: 'org', selector: 'acme' }];

/** The decision an approval writes, as the app builds it: all sixteen keys of the EDR (ADR-0110). */
const approved = (source: 'pr' | 'note') => ({
  outcome: 'approved',
  decision: {
    body: {
      edr: 1,
      id: regex('^[0-7][0-9A-HJKMNP-TV-Z]{25}$', ULID),
      slug: like('secrets-from-the-vault'),
      title: like('Secrets come from the vault'),
      status: 'accepted',
      owner: regex('^team:[a-z][a-z0-9]*(-[a-z0-9]+)*$', 'team:platform'),
      scope: [{ org: like('acme') }],
      valid_from: date('2026-11-08'),
      valid_to: nullValue(),
      review_by: date('2027-11-08'),
      supersedes: [],
      criticality: regex('^(blocking|warning|advisory)$', 'warning'),
      checks: [],
      waivers: [],
      sources: [{ type: source, url: regex('^https://\\S+$', 'https://github.com/acme/api/pull/8') }],
      tags: [],
    },
    scope_refs: [scopeRef],
    valid_from: timestamp('2026-11-08T00:00:00Z'),
  },
});

const approval = (outcome: 'approved' | 'rejected') => ({
  id: uuid(),
  proposal_id: uuid(),
  outcome,
  decision_id: outcome === 'approved' ? uuid() : nullValue(),
});

const checkApproval = (outcome: 'approved' | 'rejected') => ({ id: uuid(), proposal_id: uuid(), outcome });

const waiverForm: WaiverForm = {
  decisionId: DECISION,
  scopeId: SCOPE,
  reason: 'The migration is under way',
  ticket: 'SEC-482',
  startsAt: '2026-06-01T00:00',
  endsAt: '2026-07-01T00:00',
};
const supersessionForm: SupersessionForm = { fromId: FROM, toId: TO, effectiveAt: '2026-06-01T00:00', terms: 'baseline', deadline: '' };

describe('the writes of the web app', () => {
  it('approves a proposal from a pull request with the decision the person wrote', async () => {
    await interact(
      {
        description: 'a request to approve a proposal from a pull request',
        state: UNANSWERED,
        method: 'POST',
        path: fromProviderState('/v1/proposals/${proposalId}/approval', `/v1/proposals/${PROPOSAL}/approval`),
        requestBody: approved('pr'),
        status: 201,
        body: approval('approved'),
      },
      async (calls) => {
        const made = await calls.approveProposal(PROPOSAL, approvalRequest(draft, [SCOPE], scopeTree, ULID));
        expect(made.outcome).toBe('approved');
        expect(made.decision_id).not.toBeNull();
      },
    );
  });

  it('approves a proposal from a coding agent through the route of its own queue', async () => {
    await interact(
      {
        description: 'a request to approve a proposal from a coding agent',
        state: UNANSWERED,
        method: 'POST',
        path: fromProviderState('/v1/agent-proposals/${agentProposalId}/approval', `/v1/agent-proposals/${AGENT_PROPOSAL}/approval`),
        requestBody: approved('note'),
        status: 201,
        body: approval('approved'),
      },
      async (calls) => {
        const made = await calls.approveAgentProposal(AGENT_PROPOSAL, approvalRequest({ ...draft, sourceType: 'note' }, [SCOPE], scopeTree, ULID));
        expect(made.outcome).toBe('approved');
      },
    );
  });

  it('rejects a proposal with the outcome and nothing else', async () => {
    await interact(
      {
        description: 'a request to reject a proposal from a pull request',
        state: UNANSWERED,
        method: 'POST',
        path: fromProviderState('/v1/proposals/${proposalId}/approval', `/v1/proposals/${PROPOSAL}/approval`),
        requestBody: { outcome: 'rejected' },
        status: 201,
        body: approval('rejected'),
      },
      async (calls) => {
        expect(await calls.approveProposal(PROPOSAL, rejection)).toMatchObject({ outcome: 'rejected', decision_id: null });
      },
    );
  });

  it('is refused a second answer to a proposal', async () => {
    await interact(
      {
        description: 'a second answer to a proposal',
        state: ANSWERED,
        method: 'POST',
        path: fromProviderState('/v1/proposals/${proposalId}/approval', `/v1/proposals/${PROPOSAL}/approval`),
        requestBody: { outcome: 'rejected' },
        status: 409,
        body: { error: 'conflict' },
      },
      async (calls) => {
        await expect(calls.approveProposal(PROPOSAL, rejection)).rejects.toMatchObject({ status: 409, code: 'conflict' });
      },
    );
  });

  it('approves a drafted check with the outcome and nothing else', async () => {
    await interact(
      {
        description: 'a request to approve a drafted check',
        state: CHECK_UNANSWERED,
        method: 'POST',
        path: checkPath,
        requestBody: { outcome: 'approved' },
        status: 201,
        body: checkApproval('approved'),
      },
      async (calls) => {
        expect(await calls.approveCheckProposal(CHECK_DECISION, CHECK, checkAnswer('approved'))).toMatchObject({ outcome: 'approved' });
      },
    );
  });

  it('rejects a drafted check with the outcome and nothing else', async () => {
    await interact(
      {
        description: 'a request to reject a drafted check',
        state: CHECK_UNANSWERED,
        method: 'POST',
        path: checkPath,
        requestBody: { outcome: 'rejected' },
        status: 201,
        body: checkApproval('rejected'),
      },
      async (calls) => {
        expect(await calls.approveCheckProposal(CHECK_DECISION, CHECK, checkAnswer('rejected'))).toMatchObject({ outcome: 'rejected' });
      },
    );
  });

  it('is refused a second answer to a drafted check', async () => {
    await interact(
      {
        description: 'a second answer to a drafted check',
        state: CHECK_ANSWERED,
        method: 'POST',
        path: checkPath,
        requestBody: { outcome: 'rejected' },
        status: 409,
        body: { error: 'conflict' },
      },
      async (calls) => {
        await expect(calls.approveCheckProposal(CHECK_DECISION, CHECK, checkAnswer('rejected'))).rejects.toMatchObject({ status: 409, code: 'conflict' });
      },
    );
  });

  it('records a waiver with an expiry', async () => {
    await interact(
      {
        description: 'a request to record a waiver',
        state: TO_WAIVE,
        method: 'POST',
        path: '/v1/waivers',
        requestBody: {
          decision_id: fromProviderState('${decisionId}', DECISION),
          scope_id: scopeRef,
          reason: like('The migration is under way'),
          ticket_ref: like('SEC-482'),
          valid_from: timestamp(WRITE_FROM),
          expires_at: timestamp('2026-07-01T00:00:00Z'),
        },
        status: 201,
        body: {
          id: uuid(),
          decision_id: uuid(),
          scope_id: uuid(),
          ticket_ref: like('SEC-482'),
          valid_from: timestamp(WRITE_FROM),
          expires_at: timestamp('2026-07-01T00:00:00Z'),
        },
      },
      async (calls) => {
        expect((await calls.recordWaiver(waiverRequest(waiverForm))).ticket_ref).toBe('SEC-482');
      },
    );
  });

  it('is refused a waiver by the role policy for a viewer', async () => {
    await interact(
      {
        description: 'a request to record a waiver from a viewer',
        state: VIEWER,
        method: 'POST',
        path: '/v1/waivers',
        requestBody: {
          decision_id: DECISION,
          scope_id: SCOPE,
          reason: like('The migration is under way'),
          ticket_ref: like('SEC-482'),
          valid_from: timestamp(WRITE_FROM),
          expires_at: timestamp('2026-07-01T00:00:00Z'),
        },
        status: 403,
        body: { error: 'forbidden' },
      },
      async (calls) => {
        await expect(calls.recordWaiver(waiverRequest(waiverForm))).rejects.toMatchObject({ status: 403, code: 'forbidden' });
      },
    );
  });

  it('records a supersession from a time', async () => {
    await interact(
      {
        description: 'a request to record a supersession',
        state: TO_SUPERSEDE,
        method: 'POST',
        path: '/v1/supersessions',
        requestBody: {
          from_decision: fromProviderState('${fromDecisionId}', FROM),
          to_decision: fromProviderState('${toDecisionId}', TO),
          effective_at: timestamp(WRITE_FROM),
        },
        status: 201,
        body: { id: uuid(), from_decision: uuid(), to_decision: uuid(), effective_at: timestamp(WRITE_FROM) },
      },
      async (calls) => {
        expect((await calls.recordSupersession(supersessionRequest(supersessionForm))).effective_at).toBe(WRITE_FROM);
      },
    );
  });

  it('records the grandfather terms of the new decision', async () => {
    await interact(
      {
        description: 'a request to record the grandfather terms of a decision',
        state: TO_SUPERSEDE,
        method: 'POST',
        path: fromProviderState('/v1/decisions/${toDecisionId}/grandfather-period', `/v1/decisions/${TO}/grandfather-period`),
        requestBody: { valid_from: timestamp(WRITE_FROM) },
        status: 201,
        body: { decision_id: uuid(), valid_from: timestamp(WRITE_FROM), valid_until: nullValue() },
      },
      async (calls) => {
        const request = grandfatherRequest(supersessionForm);
        expect(request).not.toBeNull();
        expect(await calls.recordGrandfatherPeriod(TO, request ?? { valid_from: WRITE_FROM })).toMatchObject({ valid_until: null });
      },
    );
  });
  it('records the baseline of a repository for a decision that has grandfather terms', async () => {
    await interact(
      {
        description: 'a request to record the baseline of a repository',
        state: TO_BASELINE,
        method: 'POST',
        path: fromProviderState('/v1/decisions/${decisionId}/baselines', `/v1/decisions/${TO}/baselines`),
        requestBody: { repo: 'acme/payments', fingerprints: FINGERPRINTS },
        status: 201,
        body: { id: uuid(), decision_id: uuid(), repo: 'acme/payments', fingerprint_count: integer(2) },
      },
      async (calls) => {
        expect(await calls.recordBaseline(TO, baselineRequest('acme/payments', FINGERPRINTS))).toMatchObject({ repo: 'acme/payments', fingerprint_count: 2 });
      },
    );
  });

  it('reads the export the tenant holds when it is ready', async () => {
    await interact(
      {
        description: 'a request for the current export when it is ready',
        state: READY_EXPORT,
        path: '/v1/exports/current',
        status: 200,
        body: {
          id: uuid(),
          state: 'ready',
          requested_by: uuid(),
          created_at: timestamp(KNOWN),
          finished_at: timestamp(KNOWN),
          expires_at: timestamp(LATER),
          bytes: integer(1024),
          sha256: sha256('ab'.repeat(32)),
        },
      },
      async (calls) => {
        expect(await calls.currentExport()).toMatchObject({ state: 'ready' });
      },
    );
  });

  it('reads that the tenant holds no export as a 404', async () => {
    await interact(
      {
        description: 'a request for the current export when there is none',
        state: NO_EXPORT,
        path: '/v1/exports/current',
        status: 404,
        body: { error: 'not found' },
      },
      async (calls) => {
        await expect(calls.currentExport()).rejects.toMatchObject({ status: 404, code: 'not found' });
      },
    );
  });

  it('is refused the current export by the role policy for a viewer', async () => {
    await interact(
      {
        description: 'a request for the current export from a viewer',
        state: VIEWER,
        path: '/v1/exports/current',
        status: 403,
        body: { error: 'forbidden' },
      },
      async (calls) => {
        await expect(calls.currentExport()).rejects.toMatchObject({ status: 403, code: 'forbidden' });
      },
    );
  });

  it('asks for an export encrypted to one public key', async () => {
    await interact(
      {
        description: 'a request to start an export',
        state: NO_EXPORT,
        method: 'POST',
        path: '/v1/exports',
        requestBody: { recipient: AGE_RECIPIENT },
        status: 202,
        body: {
          id: uuid(),
          state: 'pending',
          requested_by: uuid(),
          created_at: timestamp(KNOWN),
          finished_at: nullValue(),
          expires_at: timestamp(LATER),
          bytes: nullValue(),
          sha256: nullValue(),
        },
      },
      async (calls) => {
        expect(await calls.startExport({ recipient: AGE_RECIPIENT })).toMatchObject({ state: 'pending', bytes: null });
      },
    );
  });

  it('is refused an export for a key the server cannot read', async () => {
    await interact(
      {
        description: 'a request to start an export for a key the server cannot read',
        state: NO_EXPORT,
        method: 'POST',
        path: '/v1/exports',
        requestBody: { recipient: 'not an age public key' },
        status: 400,
        body: { error: 'invalid query' },
      },
      async (calls) => {
        await expect(calls.startExport({ recipient: 'not an age public key' })).rejects.toMatchObject({ status: 400, code: 'invalid query' });
      },
    );
  });

  it('is refused a second export while one is pending', async () => {
    await interact(
      {
        description: 'a request to start an export while one is pending',
        state: PENDING_EXPORT,
        method: 'POST',
        path: '/v1/exports',
        requestBody: { recipient: AGE_RECIPIENT },
        status: 409,
        body: { error: 'conflict' },
      },
      async (calls) => {
        await expect(calls.startExport({ recipient: AGE_RECIPIENT })).rejects.toMatchObject({ status: 409, code: 'conflict' });
      },
    );
  });

  // The page links to the archive and the browser saves it, so the app makes no call for it. The pact holds the
  // request a click sends and the headers that make it a file. The body is the archive and is not described.
  it('downloads the archive of a ready export as an attachment', async () => {
    await pact
      .addInteraction()
      .given(READY_EXPORT)
      .uponReceiving('a request to download the archive of a ready export')
      .withRequest('GET', fromProviderState('/v1/exports/${exportId}/archive', exportArchivePath(EXPORT)), (request) => {
        request.headers({ Cookie: cookie });
      })
      .willRespondWith(200, (response) => {
        response.headers({
          'Content-Type': 'application/octet-stream',
          'Content-Disposition': regex('^attachment; filename="ipso-export-[0-9a-f-]{36}\\.age"$', `attachment; filename="ipso-export-${EXPORT}.age"`),
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        });
      })
      .executeTest(async (server) => {
        const response = await fetch(`${server.url}${exportArchivePath(EXPORT)}`, {
          headers: { Cookie: COOKIE_EXAMPLE },
          credentials: 'same-origin',
          redirect: 'error',
        });
        expect(response.status).toBe(200);
        expect(response.headers.get('Content-Disposition')).toContain('attachment');
        await response.arrayBuffer();
      });
  });

});

// The invitations screen (IPSO-166, ADR-0127). The list never holds a token. The answer to create is the one place a token
// and its link exist, so the pact matches their form and holds no secret.
const ROLE = regex('^(viewer|contributor|decision-owner|approver|admin|auditor)$', 'viewer');
const invitation = {
  id: uuid(),
  name: like('Ada'),
  role: ROLE,
  created_by: uuid(),
  created_at: timestamp(KNOWN),
  expires_at: timestamp(LATER),
};
const TOKEN_EXAMPLE = 'A'.repeat(43);
const invitationPath = fromProviderState('/v1/invitations/${invitationId}', `/v1/invitations/${INVITATION}`);

describe('the invitations screen of the web app', () => {
  it('lists the open invitations, which hold no token', async () => {
    await interact(
      {
        description: 'a request for the open invitations',
        state: ONE_INVITATION,
        path: '/v1/invitations',
        query: { limit: '25' },
        status: 200,
        body: { invitations: eachLike(invitation) },
      },
      async (calls) => {
        const page = await calls.listInvitations({ limit: 25 });
        expect(page.invitations[0]).toMatchObject({ name: 'Ada', role: 'viewer' });
        expect(page.invitations[0]).not.toHaveProperty('token');
      },
    );
  });

  it('is refused the invitations by the role policy for a viewer, which is what the menu reads', async () => {
    await interact(
      {
        description: 'a request for one open invitation from a viewer',
        state: VIEWER,
        path: '/v1/invitations',
        query: { limit: '1' },
        status: 403,
        body: { error: 'forbidden' },
      },
      async (calls) => {
        await expect(calls.listInvitations({ limit: 1 })).rejects.toMatchObject({ status: 403, code: 'forbidden' });
      },
    );
  });

  it('invites a person by name and role and gets the link once', async () => {
    await interact(
      {
        description: 'a request to invite a person',
        state: NO_INVITATION,
        method: 'POST',
        path: '/v1/invitations',
        requestBody: { name: 'Ada', role: 'viewer' },
        status: 201,
        body: {
          ...invitation,
          token: regex('^[A-Za-z0-9_-]{43}$', TOKEN_EXAMPLE),
          url: regex('^https://ipso\\.example\\.test/invitation#[A-Za-z0-9_-]{43}$', `https://ipso.example.test/invitation#${TOKEN_EXAMPLE}`),
        },
      },
      async (calls) => {
        const made = await calls.createInvitation({ name: 'Ada', role: 'viewer' });
        expect(made).toMatchObject({ name: 'Ada', role: 'viewer' });
        expect(made.url).toBe(`${new URL(made.url).origin}/invitation#${made.token}`);
      },
    );
  });

  it('is refused an invitation when the tenant already holds 1000', async () => {
    await interact(
      {
        description: 'a request to invite a person when 1000 invitations are open',
        state: FULL_INVITATIONS,
        method: 'POST',
        path: '/v1/invitations',
        requestBody: { name: 'Ada', role: 'viewer' },
        status: 409,
        body: { error: 'conflict' },
      },
      async (calls) => {
        await expect(calls.createInvitation({ name: 'Ada', role: 'viewer' })).rejects.toMatchObject({ status: 409, code: 'conflict' });
      },
    );
  });

  it('revokes an open invitation', async () => {
    await interact(
      {
        description: 'a request to revoke an open invitation',
        state: ONE_INVITATION,
        method: 'DELETE',
        path: invitationPath,
        status: 204,
      },
      async (calls) => {
        await expect(calls.revokeInvitation(INVITATION)).resolves.toBeUndefined();
      },
    );
  });

  it('reads an invitation that is gone as a 404', async () => {
    await interact(
      {
        description: 'a request to revoke an invitation that is not open',
        state: NO_INVITATION,
        method: 'DELETE',
        path: `/v1/invitations/${NO_SUCH_INVITATION}`,
        status: 404,
        body: { error: 'not found' },
      },
      async (calls) => {
        await expect(calls.revokeInvitation(NO_SUCH_INVITATION)).rejects.toMatchObject({ status: 404, code: 'not found' });
      },
    );
  });
});

// The premises page (IPSO-155, ADR-0119). Each interaction plays the app's own call with the request its own helpers build.
// A reason state seeds a decision and a premise, so the clearance path names both with one fromProviderState expression.
const PREMISE_DECISION = '1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f';
const PREMISE = 'tls-version';
const HOST = 'status.example.com';
const clearancePath = fromProviderState('/v1/decisions/${decisionId}/premises/${premiseId}/clearance', `/v1/decisions/${PREMISE_DECISION}/premises/${PREMISE}/clearance`);

describe('the premises page of the web app', () => {
  it('lists the open review reasons with the fail that opened each', async () => {
    await interact(
      {
        description: 'a request for the open review reasons',
        state: OPEN_REASON,
        path: '/v1/premise-reasons',
        query: { limit: '25' },
        status: 200,
        body: {
          premise_reasons: eachLike({
            id: uuid(),
            decision_id: uuid(),
            premise_id: like(PREMISE),
            opened_at: timestamp(KNOWN),
            kind: regex('^(json|prompt)$', 'json'),
            url: like('https://status.example.com/tls.json'),
            pointer: like('/min'),
            expected: like('1.3'),
            observed: like('1.2'),
          }),
        },
      },
      async (calls) => {
        const page = await calls.listPremiseReasons({ limit: 25 });
        expect(page.premise_reasons[0]).toMatchObject({ premise_id: PREMISE, pointer: '/min' });
      },
    );
  });

  it('lists the latest row of each host of the allowlist', async () => {
    await interact(
      {
        description: 'a request for the allowlist',
        state: ALLOWED_HOST,
        path: '/v1/premise-hosts',
        query: { limit: '25' },
        status: 200,
        body: { premise_hosts: eachLike({ id: uuid(), host: like(HOST), allowed: like(true) }) },
      },
      async (calls) => {
        expect((await calls.listPremiseHosts({ limit: 25 })).premise_hosts[0]).toMatchObject({ host: HOST });
      },
    );
  });

  it('clears a review reason with an empty body', async () => {
    await interact(
      {
        description: 'a request to clear a review reason',
        state: OPEN_REASON,
        method: 'POST',
        path: clearancePath,
        requestBody: {},
        status: 201,
        body: { id: uuid(), decision_id: uuid(), premise_id: like(PREMISE) },
      },
      async (calls) => {
        expect(await calls.clearPremiseReason(PREMISE_DECISION, PREMISE, clearance())).toMatchObject({ premise_id: PREMISE });
      },
    );
  });

  it('is refused a second clearance, because the reason is no longer open', async () => {
    await interact(
      {
        description: 'a request to clear a review reason that was cleared',
        state: CLEARED_REASON,
        method: 'POST',
        path: clearancePath,
        requestBody: {},
        status: 404,
        body: { error: 'not found' },
      },
      async (calls) => {
        await expect(calls.clearPremiseReason(PREMISE_DECISION, PREMISE, clearance())).rejects.toMatchObject({ status: 404, code: 'not found' });
      },
    );
  });

  it('allows a host', async () => {
    await interact(
      {
        description: 'a request to allow a host',
        state: ALLOWED_HOST,
        method: 'POST',
        path: '/v1/premise-hosts',
        requestBody: { host: HOST, allowed: true },
        status: 201,
        body: { id: uuid(), host: like(HOST), allowed: true },
      },
      async (calls) => {
        expect(await calls.allowPremiseHost(hostRequest(HOST, true))).toMatchObject({ host: HOST, allowed: true });
      },
    );
  });

  it('withdraws a host', async () => {
    await interact(
      {
        description: 'a request to withdraw a host',
        state: ALLOWED_HOST,
        method: 'POST',
        path: '/v1/premise-hosts',
        requestBody: { host: HOST, allowed: false },
        status: 201,
        body: { id: uuid(), host: like(HOST), allowed: false },
      },
      async (calls) => {
        expect(await calls.allowPremiseHost(hostRequest(HOST, false))).toMatchObject({ host: HOST, allowed: false });
      },
    );
  });
});

// The role bindings (IPSO-147, ADR-0128). There is no roles screen. The pact covers the three routes the way the web
// app covers every route: the methods of calls.ts play them. A list of one row is a tenant-wide binding, so scope_id
// is null. A grant and a revoke name the row the provider state seeded.
const ONE_BINDING = 'tenant A holds one role binding, and the session belongs to an admin';
const GRANT_BINDING = 'tenant A holds a person with no such binding, and the session belongs to an admin';
const REVOKE_BINDING = 'tenant A holds a role binding that can be revoked, and the session belongs to an admin';
const LAST_ADMIN = 'tenant A holds one admin, and the session belongs to an admin';
const ADMIN = 'the session belongs to an admin of tenant A';
const PRINCIPAL = '0194f2a0-0000-7000-8000-000000000c01';
const BINDING = '0194f2a0-0000-7000-8000-000000000c02';
const NO_SUCH_BINDING = '0194f2a0-0000-7000-8000-000000000cff';
const BINDING_ROLE = regex('^(viewer|contributor|decision-owner|approver|admin|auditor|agent)$', 'viewer');
const roleBinding = {
  id: uuid(),
  principal_id: uuid(),
  role: BINDING_ROLE,
  scope_id: nullValue(),
};
const bindingPath = fromProviderState('/v1/role-bindings/${bindingId}', `/v1/role-bindings/${BINDING}`);

describe('the role bindings of the web app', () => {
  it('lists the role bindings, a tenant-wide one with a null scope', async () => {
    await interact(
      {
        description: 'a request for the role bindings',
        state: ONE_BINDING,
        path: '/v1/role-bindings',
        query: { limit: '1' },
        status: 200,
        body: { role_bindings: eachLike(roleBinding) },
      },
      async (calls) => {
        const page = await calls.listRoleBindings({ limit: 1 });
        expect(page.role_bindings[0]).toMatchObject({ role: 'viewer', scope_id: null });
      },
    );
  });

  it('is refused the role bindings by the role policy for a viewer', async () => {
    await interact(
      {
        description: 'a request for one role binding from a viewer',
        state: VIEWER,
        path: '/v1/role-bindings',
        query: { limit: '1' },
        status: 403,
        body: { error: 'forbidden' },
      },
      async (calls) => {
        await expect(calls.listRoleBindings({ limit: 1 })).rejects.toMatchObject({ status: 403, code: 'forbidden' });
      },
    );
  });

  it('grants a role over the whole tenant', async () => {
    await interact(
      {
        description: 'a request to grant a role',
        state: GRANT_BINDING,
        method: 'POST',
        path: '/v1/role-bindings',
        requestBody: { principal_id: fromProviderState('${principalId}', PRINCIPAL), role: 'viewer' },
        status: 201,
        body: roleBinding,
      },
      async (calls) => {
        const made = await calls.grantRoleBinding({ principal_id: PRINCIPAL, role: 'viewer' });
        expect(made).toMatchObject({ role: 'viewer', scope_id: null });
      },
    );
  });

  it('revokes a role binding', async () => {
    await interact(
      {
        description: 'a request to revoke a role binding',
        state: REVOKE_BINDING,
        method: 'DELETE',
        path: bindingPath,
        status: 204,
      },
      async (calls) => {
        await expect(calls.revokeRoleBinding(BINDING)).resolves.toBeUndefined();
      },
    );
  });

  it('refuses to revoke the only admin', async () => {
    await interact(
      {
        description: 'a request to revoke the only admin',
        state: LAST_ADMIN,
        method: 'DELETE',
        path: bindingPath,
        status: 409,
        body: { error: 'conflict' },
      },
      async (calls) => {
        await expect(calls.revokeRoleBinding(BINDING)).rejects.toMatchObject({ status: 409, code: 'conflict' });
      },
    );
  });

  it('reads a role binding that is gone as a 404', async () => {
    await interact(
      {
        description: 'a request to revoke a role binding that does not exist',
        state: ADMIN,
        method: 'DELETE',
        path: `/v1/role-bindings/${NO_SUCH_BINDING}`,
        status: 404,
        body: { error: 'not found' },
      },
      async (calls) => {
        await expect(calls.revokeRoleBinding(NO_SUCH_BINDING)).rejects.toMatchObject({ status: 404, code: 'not found' });
      },
    );
  });
});

// Verifiable decisions, assisted authoring, and Decision Health (ADR-0161, ADR-0163).
const HUMAN_AUTHORING = 'tenant A holds a pending human proposal and an org scope, and the session belongs to an approver';

const decisionHealthShape = {
  id: like('00000000-0000-7000-8000-000000000001'),
  slug: like('use-tls'),
  title: like('use-tls'),
  criticality: like('warning'),
  validity: {
    state: regex('^(valid|needs_review|superseded|expired)$', 'valid'),
    status: like('accepted'),
    open_premise_reasons: [],
  },
  compliance: {
    state: regex('^(compliant|violated|waived|stale|unverified)$', 'unverified'),
    scopes: [],
  },
};

describe('verifiable decisions and decision health in the web app', () => {
  it('searches decisions in force with full-text query q', async () => {
    await interact(
      {
        description: 'a full-text search for decisions in force',
        state: REGISTRY,
        path: '/v1/decisions',
        query: { q: 'tls', limit: '50' },
        status: 200,
        body: decisionPage,
      },
      async (calls) => {
        const page = await calls.listDecisions({ q: 'tls', limit: 50 });
        expect(page.decisions).not.toHaveLength(0);
      },
    );
  });

  it('lists decision validity and compliance health', async () => {
    await interact(
      {
        description: 'a request for decision health summaries',
        state: REGISTRY,
        path: '/v1/decisions/health',
        query: { q: 'tls', limit: '50' },
        status: 200,
        body: { decisions: eachLike(decisionHealthShape) },
      },
      async (calls) => {
        const page = await calls.listDecisionsHealth({ q: 'tls', limit: 50 });
        expect(page.decisions[0]?.validity.state).toBe('valid');
      },
    );
  });

  it('reads validity and compliance health of one decision by slug', async () => {
    await interact(
      {
        description: 'a request for the health of the decision use-tls',
        state: REGISTRY,
        path: '/v1/decisions/use-tls/health',
        status: 200,
        body: decisionHealthShape,
      },
      async (calls) => {
        const item = await calls.getDecisionHealth('use-tls');
        expect(item.slug).toBe('use-tls');
      },
    );
  });

  it('analyzes verifiability of drafted decision prose', async () => {
    await interact(
      {
        description: 'a request to analyze decision verifiability',
        state: REGISTRY,
        method: 'POST',
        path: '/v1/verifiability',
        requestBody: {
          title: 'Use TLS where appropriate',
          statement: 'Services should use TLS where appropriate.',
        },
        status: 200,
        body: {
          classification: regex('^(verifiable|ambiguous|human_attestation_only)$', 'ambiguous'),
          summary: like('Contains hedging words.'),
          suggestions: eachLike('State explicit port and TLS version constraints.'),
          candidate_checks: eachLike({
            engine: regex('^(opa|semgrep|checkov|kyverno|llm|llm-advisory)$', 'llm'),
            target: like('json-snapshot'),
            mode: regex('^(block|warn|advise)$', 'warn'),
            rationale: like('Evaluate snapshot against rubric.'),
          }),
          candidate_premises: [],
          ai_generated: like(false),
        },
      },
      async (calls) => {
        const out = await calls.analyzeVerifiability({
          title: 'Use TLS where appropriate',
          statement: 'Services should use TLS where appropriate.',
        });
        expect(out.classification).toBe('ambiguous');
      },
    );
  });

  it('lists pending human proposals and submits a human proposal', async () => {
    await interact(
      {
        description: 'a request for pending human proposals',
        state: HUMAN_AUTHORING,
        path: '/v1/human-proposals',
        query: { limit: '25' },
        status: 200,
        body: {
          human_proposals: eachLike({
            id: uuid(),
            principal_id: uuid(),
            status: 'pending',
            payload: like({ title: 'Deny default egress' }),
            captured_at: timestamp(KNOWN),
          }),
        },
      },
      async (calls) => {
        const page = await calls.listHumanProposals({ limit: 25 });
        expect(page.human_proposals).not.toHaveLength(0);
      },
    );

    await interact(
      {
        description: 'a request to create and contextually approve a human proposal',
        state: HUMAN_AUTHORING,
        method: 'POST',
        path: '/v1/human-proposals',
        requestBody: {
          title: 'Deny unrestricted production egress',
          statement: 'Production firewalls must deny 0.0.0.0/0 egress.',
          owner: 'team:security',
          criticality: 'blocking',
          scope_refs: [scopeRef],
          approve_now: true,
        },
        status: 201,
        body: {
          proposal_id: uuid(),
          status: 'approved',
          decision_id: uuid(),
          slug: like('deny-unrestricted-production-egress'),
        },
      },
      async (calls) => {
        const res = await calls.createHumanProposal({
          title: 'Deny unrestricted production egress',
          statement: 'Production firewalls must deny 0.0.0.0/0 egress.',
          owner: 'team:security',
          criticality: 'blocking',
          scope_refs: [SCOPE],
          approve_now: true,
        });
        expect(res.status).toBe('approved');
      },
    );
  });
});

// The opt-in of decision extraction (IPSO-180, ADR-0222). The state sets every setting of tenant A before each
// interaction, so a write of one does not reach the next. The write holds the settings the read answered with.
const EXTRACTION_OFF = 'tenant A has not turned decision extraction on, and the session belongs to an admin';
const POLICY = {
  allow_authoring_assist: false,
  allow_check_eval: true,
  allow_agent_proposal_relations: false,
  allow_decision_extraction: false,
  advisory_repositories: ['acme/api'],
};

describe('the decision extraction setting', () => {
  it('reads what the tenant lets a model do', async () => {
    await interact(
      {
        description: 'a request for the model policy of the tenant',
        state: EXTRACTION_OFF,
        path: '/v1/llm-policy',
        status: 200,
        body: { ...POLICY, updated_at: timestamp(KNOWN) },
      },
      async (calls) => {
        expect(await calls.llmPolicy()).toMatchObject({ allow_decision_extraction: false, allow_check_eval: true });
      },
    );
  });

  it('turns extraction on and sends the other settings back as they were', async () => {
    await interact(
      {
        description: 'a request to turn decision extraction on',
        state: EXTRACTION_OFF,
        method: 'PUT',
        path: '/v1/llm-policy',
        requestBody: { ...POLICY, allow_decision_extraction: true },
        status: 200,
        body: { ...POLICY, allow_decision_extraction: true, updated_at: timestamp(KNOWN) },
      },
      async (calls) => {
        expect(await calls.setLLMPolicy(extractionRequest({ ...POLICY, updated_at: KNOWN }, true))).toMatchObject({ allow_decision_extraction: true });
      },
    );
  });

  it('is refused the change when the person is not an admin', async () => {
    await interact(
      {
        description: 'a request by a viewer to turn decision extraction on',
        state: VIEWER,
        method: 'PUT',
        path: '/v1/llm-policy',
        requestBody: { ...POLICY, allow_decision_extraction: true },
        status: 403,
        body: { error: 'forbidden' },
      },
      async (calls) => {
        await expect(calls.setLLMPolicy(extractionRequest(POLICY, true))).rejects.toMatchObject({ status: 403, code: 'forbidden' });
      },
    );
  });
});
