// A stand-in for the control plane, as far as the web app uses it. It keeps the rules of the real one that a
// client can break: no session is a 401, a query key the route does not list is a 400, a list pages by id from
// the highest, a write needs a JSON body with no key the route does not list, a draft or a drafted check is
// answered once, and a review reason is cleared once.
// `respond` takes the state of its writes as an argument, so a test starts from nothing and `npm run fixtures`
// keeps one state for as long as it runs. The role policy is not played here: every person may write.
import type { Decision, HumanProposal, LLMPolicy, PremiseHost, Waiver } from '../src/api/types.ts';
import { advisoryVerdicts, agentProposals, checkProposals, decisionHealthOf, decisions, humanProposals, ids, premiseHostRows, premiseReasons, proposals, scopes, verdicts, waivers } from './data.ts';

export interface FixtureRequest {
  method: string;
  /** The path and the query, as the server received them. */
  url: string;
  cookie: string;
  /** The Content-Type of a write, and the body as text. */
  contentType?: string;
  body?: string;
}

/** What the writes of one run changed. */
export interface FixtureState {
  /** The ids of the drafts and drafted checks a person answered. An answered one leaves its queue. */
  answered: Set<string>;
  decisions: Decision[];
  waivers: Waiver[];
  /** The decisions that have a successor: a decision is superseded once. */
  superseded: Set<string>;
  /** The decisions that have grandfather terms: a decision has one set. */
  terms: Set<string>;
  /** The decision and repository of each baseline a person recorded: there is one for each pair. */
  baselined: Set<string>;
  sequence: number;
  /** What the tenant lets a model do. Every setting is off until a person changes it. */
  policy: LLMPolicy;
  /** The one export the tenant holds, as the stand-in makes it. */
  held: FixtureExport | null;
  /** The ids of the review reasons a person cleared. A cleared reason leaves the list. */
  cleared: Set<string>;
  /** The rows added to the allowlist, after those of the data. The latest row of a host decides. */
  hosts: PremiseHost[];
  /** The invitations an admin made and nobody used or revoked yet (ADR-0127). A token is never kept: the link is the answer to create. */
  invitations: FixtureInvitation[];
  /** Pending human proposals created via POST /v1/human-proposals. */
  humanProposals: HumanProposal[];
}

/** An invitation of the stand-in, as the list shows it. It holds no token, like the table of the server. */
export interface FixtureInvitation {
  id: string;
  name: string;
  role: string;
  created_by: string;
  created_at: string;
  expires_at: string;
}

/** An export asked for through POST /v1/exports. Its state follows the time since it was asked. */
export interface FixtureExport {
  id: string;
  recipient: string;
  /** Milliseconds since the epoch. */
  createdAt: number;
}

export function newFixtureState(): FixtureState {
  return { answered: new Set(), decisions: [], waivers: [], superseded: new Set([ids.legacyFtp]), terms: new Set(), baselined: new Set(), sequence: 1000, policy: { allow_authoring_assist: false, allow_check_eval: false, allow_agent_proposal_relations: false, allow_decision_extraction: false, advisory_repositories: [] }, held: null, cleared: new Set(), hosts: [], invitations: [], humanProposals: [] };
}

export interface FixtureReply {
  status: number;
  headers: Record<string, string>;
  body?: unknown;
  /** A body that is not JSON, such as the archive of an export. It is sent as it is. */
  raw?: string;
}

export const SESSION_COOKIE = 'fixtures-session';
export const CHOICE_COOKIE = 'fixtures-choice';

export const FIXTURE_TENANTS = [
  { id: '00000000-0000-4000-8000-00000000000a', name: 'Acme Europe' },
  { id: '00000000-0000-4000-8000-00000000000b', name: 'Beta Platform' },
] as const;

/** The one invitation token that is open in the fixtures: 43 characters of unpadded base64url, like a real one. */
export const OPEN_INVITATION = 'o'.repeat(43);
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const PROVIDERS = ['dex', 'github'];

// The invitations of the stand-in (ADR-0127): the six roles a person may hold, an invitation that lasts seven days, at
// most 1000 open at once, and a link made of the public origin, /invitation and the token in the fragment.
const INVITATION_ROLES = ['viewer', 'contributor', 'decision-owner', 'approver', 'admin', 'auditor'];
const INVITATION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_OPEN_INVITATIONS = 1000;
const INVITATION_ORIGIN = 'https://ipso.example.test';
const INVITER = '0194f2a0-0000-7000-8000-0000000000a1';

/** 32 random bytes as unpadded base64url, like the token of the server. */
function newToken(): string {
  const raw = globalThis.crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...raw)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const json = (status: number, body: unknown, headers: Record<string, string> = {}): FixtureReply => ({ status, headers, body });
const error = (status: number, code: string, headers: Record<string, string> = {}): FixtureReply => json(status, { error: code }, headers);

const PAGED = ['limit', 'before'];
const TIMES = ['valid', 'known'];
const SUBJECT = ['repo', 'path', 'env'];

function page<T extends { id: string }>(items: T[], query: URLSearchParams): T[] {
  const limit = Math.min(Math.max(Number(query.get('limit') ?? 50) || 50, 1), 100);
  const before = query.get('before');
  return [...items]
    .sort((a, b) => (a.id < b.id ? 1 : -1))
    .filter((item) => before === null || item.id < before)
    .slice(0, limit);
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const SLUG = /^[a-z0-9]+(-[a-z0-9]+)*$/;
// A host of the allowlist is a DNS name in lowercase ASCII and never an address (ADR-0098). This is the rule of the
// server, written out again on purpose: the app's own check (src/state/premises.ts) is tested against it.
const HOST = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const NUMERIC_HOST = /^[0-9.]+$/;
const MAX_BODY = 1 << 20;
// A baseline is 1 to 100,000 digests of 64 lowercase hexadecimal characters, for a repository the registry can store
// (ADR-0051, ADR-0052). The rule of the server, written out again on purpose: the app's own check (src/state/baseline.ts)
// is tested against it.
const DIGEST = /^[0-9a-f]{64}$/;
const REPO = /^[a-z0-9][a-z0-9._-]{0,62}(\/[a-z0-9._-]{1,100}){1,10}$/;
const DOT_SEGMENT = /(^|\/)\.{1,2}(\/|$)/;
const MAX_FINGERPRINTS = 100000;
const WAIVER_MAX = 90 * 24 * 60 * 60 * 1000;

// The export of the stand-in (ADR-0111, ADR-0115): pending for a few seconds, running for a few more, then
// ready. It is kept for 24 hours, and a new request is refused for ten minutes after the last one finished.
export const EXPORT_PENDING_MS = 3000;
export const EXPORT_READY_MS = 8000;
const EXPORT_KEPT_MS = 24 * 60 * 60 * 1000;
const EXPORT_COOLDOWN_MS = 10 * 60 * 1000;
/** A hybrid age public key, the only kind the server reads (ADR-0196). */
const RECIPIENT = /^age1pq1[0-9a-z]+$/;
/** What a download of the stand-in sends. It is not encrypted and it is not a tenant export. */
export const EXPORT_ARCHIVE = 'age-encryption.org/v1\nThis is the archive of the fixtures server. It is not encrypted and it is not a tenant export.\n';
export const EXPORT_BYTES = new TextEncoder().encode(EXPORT_ARCHIVE).length;
export const EXPORT_SHA256 = '999a9446a18cbcb3bd915ffdd19297e0fa5c0528950f6518e00b27b4fa76c115';

function exportState(held: FixtureExport, now: Date): 'pending' | 'running' | 'ready' {
  const age = now.getTime() - held.createdAt;
  return age < EXPORT_PENDING_MS ? 'pending' : age < EXPORT_READY_MS ? 'running' : 'ready';
}

/** The export in the shape of the Export schema, or null when it has expired. */
function exportBody(held: FixtureExport | null, now: Date) {
  if (!held) return null;
  const state = exportState(held, now);
  const finished = held.createdAt + EXPORT_READY_MS;
  const expires = (state === 'ready' ? finished : held.createdAt) + EXPORT_KEPT_MS;
  if (expires <= now.getTime()) return null;
  return {
    id: held.id,
    state,
    requested_by: '0194f2a0-0000-7000-8000-0000000000a1',
    created_at: new Date(held.createdAt).toISOString(),
    finished_at: state === 'ready' ? new Date(finished).toISOString() : null,
    expires_at: new Date(expires).toISOString(),
    bytes: state === 'ready' ? EXPORT_BYTES : null,
    sha256: state === 'ready' ? EXPORT_SHA256 : null,
  };
}

type Fields = Record<string, unknown>;
type Parsed = { ok: true; fields: Fields } | { ok: false; reply: FixtureReply };

const isTime = (value: unknown): value is string => typeof value === 'string' && TIME.test(value) && !Number.isNaN(Date.parse(value));
const isUuid = (value: unknown): value is string => typeof value === 'string' && UUID.test(value);
const isRecord = (value: unknown): value is Fields => typeof value === 'object' && value !== null && !Array.isArray(value);

/** One text column of a waiver: 1 to `max` characters, no space at either end, no control character. */
function isText(value: unknown, max: number): value is string {
  if (typeof value !== 'string') return false;
  const length = [...value].length;
  return length >= 1 && length <= max && value.trim() === value && !/\p{Cc}/u.test(value);
}

/** The body of a write: JSON, an object, and no key the route does not list. */
function parse(request: FixtureRequest, allowed: string[]): Parsed {
  if (!/^application\/json\s*(;|$)/i.test(request.contentType ?? '')) return { ok: false, reply: error(415, 'unsupported media type') };
  const text = request.body ?? '';
  if (text.length > MAX_BODY) return { ok: false, reply: error(413, 'too large') };
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, reply: error(400, 'invalid query') };
  }
  if (!isRecord(value) || Object.keys(value).some((key) => !allowed.includes(key))) return { ok: false, reply: error(400, 'invalid query') };
  return { ok: true, fields: value };
}

/** The latest row of each host, the one a probe reads: the greatest id, as a row written later has a greater one. */
function latestHosts(rows: PremiseHost[]): PremiseHost[] {
  const latest = new Map<string, PremiseHost>();
  for (const row of rows) {
    const held = latest.get(row.host);
    if (!held || held.id < row.id) latest.set(row.host, row);
  }
  return [...latest.values()];
}

const fresh = (state: FixtureState): string => `0194f2a0-0000-7000-8000-${String(++state.sequence).padStart(12, '0')}`;

/** The invitations that have not expired: past its seven days an invitation is refused and is no longer listed. */
const open = (state: FixtureState, now: Date): FixtureInvitation[] => state.invitations.filter((invitation) => Date.parse(invitation.expires_at) > now.getTime());

/** Revokes an open invitation: 204, or 404 for one that was used, revoked or has expired, and for an id the tenant does not have. */
function remove(path: string, now: Date, state: FixtureState): FixtureReply {
  const found = /^\/v1\/invitations\/([^/]+)$/.exec(path);
  if (!found) return error(404, 'not found');
  const id = decodeURIComponent(found[1] ?? '');
  if (!isUuid(id)) return error(400, 'invalid query');
  const live = open(state, now);
  if (!live.some((invitation) => invitation.id === id)) return error(404, 'not found');
  state.invitations = live.filter((invitation) => invitation.id !== id);
  return { status: 204, headers: {} };
}

function write(request: FixtureRequest, path: string, now: Date, state: FixtureState): FixtureReply {
  const known = (id: string) => [...decisions, ...state.decisions].some((decision) => decision.id === id);
  const bad = error(400, 'invalid query');

  const approval = /^\/v1\/(proposals|agent-proposals|human-proposals)\/([^/]+)\/approval$/.exec(path);
  if (approval) {
    const id = decodeURIComponent(approval[2] ?? '');
    const parsed = parse(request, ['outcome', 'decision']);
    if (!parsed.ok) return parsed.reply;
    const { outcome, decision } = parsed.fields;
    if (outcome !== 'approved' && outcome !== 'rejected') return bad;
    if ((outcome === 'approved') !== (decision !== undefined)) return bad;
    let draft: Fields | null = null;
    if (outcome === 'approved') {
      if (!isRecord(decision) || Object.keys(decision).some((key) => !['body', 'scope_refs', 'valid_from'].includes(key))) return bad;
      const { body, scope_refs: refs, valid_from: from } = decision;
      if (!isRecord(body) || typeof body.slug !== 'string' || !SLUG.test(body.slug) || body.slug.length > 128) return bad;
      if (typeof body.title !== 'string' || [...body.title].length < 1 || [...body.title].length > 300 || body.title.trim() !== body.title) return bad;
      if (!Array.isArray(refs) || refs.length < 1 || refs.length > 100 || !refs.every((ref) => scopes.some((scope) => scope.id === ref))) return bad;
      if (!isTime(from)) return bad;
      draft = body;
    }
    const queue =
      approval[1] === 'proposals'
        ? proposals(now)
        : approval[1] === 'agent-proposals'
          ? agentProposals(now)
          : [...humanProposals(now), ...state.humanProposals];
    if (!queue.some((item) => item.id === id)) return error(404, 'not found');
    if (state.answered.has(id)) return error(409, 'conflict');
    state.answered.add(id);
    let decisionId: string | null = null;
    if (draft) {
      decisionId = fresh(state);
      state.decisions.push({ id: decisionId, version: 1, body: draft });
    }
    return json(201, { id: fresh(state), proposal_id: id, outcome, decision_id: decisionId });
  }

  if (path === '/v1/verifiability') {
    const parsed = parse(request, ['title', 'statement', 'context', 'repo', 'env']);
    if (!parsed.ok) return parsed.reply;
    const { title, statement } = parsed.fields;
    if (typeof title !== 'string' || !title.trim() || typeof statement !== 'string' || !statement.trim()) return bad;
    const lower = statement.toLowerCase();
    const hedge = ['where appropriate', 'when possible', 'as needed', 'best effort'].some((w) => lower.includes(w));
    return json(200, {
      classification: hedge ? 'ambiguous' : 'verifiable',
      summary: hedge
        ? 'The statement contains hedging words that cannot be enforced deterministically without concrete thresholds.'
        : 'The statement names concrete technical invariants suitable for automated verification.',
      suggestions: hedge ? ['Replace hedging phrases with explicit ports, CIDRs, or resource attributes.'] : [],
      candidate_checks: [
        {
          engine: 'llm',
          target: 'json-snapshot',
          mode: 'warn',
          max_age_days: 7,
          rationale: 'Verify live configuration snapshots with grounded quotes.',
          llm_spec: JSON.stringify({
            version: 1,
            target: 'json-snapshot',
            rubric: statement.trim(),
            fixtures: [
              { id: 'compliant', expect: 'allow', input: '{"cidr":"10.0.0.0/8"}' },
              { id: 'violating', expect: 'deny', input: '{"cidr":"0.0.0.0/0"}', note: '0.0.0.0/0' },
            ],
          }),
        },
      ],
      candidate_premises: [
        {
          id: 'periodic-architecture-review',
          statement: 'Underlying platform assumptions remain unchanged.',
          every: 30,
        },
      ],
      ai_generated: true,
      model_id: 'mistral-large-latest',
      prompt_version: 'verifiability-v1',
    });
  }

  if (path === '/v1/human-proposals') {
    const parsed = parse(request, ['title', 'statement', 'context', 'owner', 'criticality', 'review_by', 'premises', 'checks', 'scope_refs', 'approve_now']);
    if (!parsed.ok) return parsed.reply;
    const { title, statement, scope_refs: refs, approve_now: approveNow } = parsed.fields;
    if (typeof title !== 'string' || !title.trim() || typeof statement !== 'string' || !statement.trim()) return bad;
    if (!Array.isArray(refs) || refs.length < 1 || refs.length > 100) return bad;
    if (Array.isArray(parsed.fields.checks)) {
      for (const ch of parsed.fields.checks) {
        if (typeof ch !== 'object' || ch === null) return bad;
        const rec = ch as Record<string, unknown>;
        if (rec.engine === 'llm' && approveNow === true && (typeof rec.llm_spec !== 'object' || rec.llm_spec === null)) {
          return bad;
        }
        if (rec.engine === 'llm' && typeof rec.llm_spec === 'object' && rec.llm_spec !== null) {
          const spec = rec.llm_spec as Record<string, unknown>;
          if (spec.version !== 1 || typeof spec.rubric !== 'string' || !spec.rubric.trim()) return bad;
          if (Array.isArray(spec.fixtures)) {
            for (const fx of spec.fixtures) {
              if (typeof fx !== 'object' || fx === null) return bad;
              const fRec = fx as Record<string, unknown>;
              if (typeof fRec.id !== 'string' || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(fRec.id)) return bad;
              if ('name' in fRec || 'expected_quote' in fRec) return bad;
            }
          }
        }
      }
    }
    const slug = title
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '') || 'decision';
    const proposalId = fresh(state);
    if (approveNow === true) {
      const decisionId = fresh(state);
      state.decisions.push({
        id: decisionId,
        version: 1,
        body: {
          edr_version: '1.1',
          slug,
          title: title.trim(),
          statement: statement.trim(),
          status: Array.isArray(parsed.fields.checks) && parsed.fields.checks.length > 0 ? 'verified' : 'accepted',
          owner: typeof parsed.fields.owner === 'string' && parsed.fields.owner ? parsed.fields.owner : 'team:platform',
          criticality: typeof parsed.fields.criticality === 'string' ? parsed.fields.criticality : 'warning',
        },
      });
      return json(201, { proposal_id: proposalId, status: 'approved', decision_id: decisionId, slug });
    }
    state.humanProposals.push({
      id: proposalId,
      principal_id: INVITER,
      status: 'pending',
      payload: { slug, title: title.trim(), statement: statement.trim() },
      captured_at: now.toISOString(),
    });
    return json(201, { proposal_id: proposalId, status: 'pending', slug });
  }

  // The answer to a drafted check (ADR-0116): an outcome and nothing else, under the decision the check is for.
  const checkAnswer = /^\/v1\/decisions\/([^/]+)\/check-proposals\/([^/]+)\/approval$/.exec(path);
  if (checkAnswer) {
    const decisionId = decodeURIComponent(checkAnswer[1] ?? '');
    const id = decodeURIComponent(checkAnswer[2] ?? '');
    const parsed = parse(request, ['outcome']);
    if (!parsed.ok) return parsed.reply;
    const { outcome } = parsed.fields;
    if (outcome !== 'approved' && outcome !== 'rejected') return bad;
    if (!checkProposals(now).some((item) => item.id === id && item.decision_id === decisionId)) return error(404, 'not found');
    if (state.answered.has(id)) return error(409, 'conflict');
    state.answered.add(id);
    return json(201, { id: fresh(state), proposal_id: id, outcome });
  }

  // The clearance of a review reason (ADR-0109): an empty object, under the decision and the premise the reason is on.
  const clearance = /^\/v1\/decisions\/([^/]+)\/premises\/([^/]+)\/clearance$/.exec(path);
  if (clearance) {
    const decisionId = decodeURIComponent(clearance[1] ?? '');
    const premiseId = decodeURIComponent(clearance[2] ?? '');
    if (!isUuid(decisionId) || !SLUG.test(premiseId) || premiseId.length > 128) return bad;
    const parsed = parse(request, []);
    if (!parsed.ok) return parsed.reply;
    const open = premiseReasons(now).find((reason) => reason.decision_id === decisionId && reason.premise_id === premiseId && !state.cleared.has(reason.id));
    if (!open) return error(404, 'not found');
    state.cleared.add(open.id);
    return json(201, { id: fresh(state), decision_id: decisionId, premise_id: premiseId });
  }

  // An allow or a withdraw: one more row of the allowlist, and the latest row of a host decides.
  if (path === '/v1/premise-hosts') {
    const parsed = parse(request, ['host', 'allowed']);
    if (!parsed.ok) return parsed.reply;
    const { host, allowed } = parsed.fields;
    if (typeof host !== 'string' || typeof allowed !== 'boolean') return bad;
    const name = host.toLowerCase();
    if (name.length < 1 || name.length > 253 || !HOST.test(name) || NUMERIC_HOST.test(name)) return bad;
    const row: PremiseHost = { id: fresh(state), host: name, allowed };
    state.hosts.push(row);
    return json(201, row);
  }

  // An invitation: the name and the one role. An expired invitation is gone, so it is dropped when one is made.
  if (path === '/v1/invitations') {
    const parsed = parse(request, ['name', 'role']);
    if (!parsed.ok) return parsed.reply;
    const { name, role } = parsed.fields;
    if (!isText(name, 200) || typeof role !== 'string' || !INVITATION_ROLES.includes(role)) return bad;
    state.invitations = open(state, now);
    if (state.invitations.length >= MAX_OPEN_INVITATIONS) return error(409, 'conflict');
    const made: FixtureInvitation = {
      id: fresh(state),
      name,
      role,
      created_by: INVITER,
      created_at: now.toISOString(),
      expires_at: new Date(now.getTime() + INVITATION_TTL_MS).toISOString(),
    };
    state.invitations.push(made);
    const token = newToken();
    return json(201, { ...made, token, url: `${INVITATION_ORIGIN}/invitation#${token}` });
  }

  if (path === '/v1/exports') {
    const parsed = parse(request, ['recipient']);
    if (!parsed.ok) return parsed.reply;
    const { recipient } = parsed.fields;
    if (typeof recipient !== 'string' || recipient.length > 4096 || !RECIPIENT.test(recipient)) return bad;
    const current = exportBody(state.held, now);
    if (current && current.state !== 'ready') return error(409, 'conflict');
    if (current?.finished_at) {
      const wait = Date.parse(current.finished_at) + EXPORT_COOLDOWN_MS - now.getTime();
      if (wait > 0) return error(429, 'rate limited', { 'Retry-After': String(Math.ceil(wait / 1000)) });
    }
    state.held = { id: fresh(state), recipient, createdAt: now.getTime() };
    return json(202, exportBody(state.held, now));
  }

  if (path === '/v1/waivers') {
    const parsed = parse(request, ['decision_id', 'scope_id', 'reason', 'ticket_ref', 'valid_from', 'expires_at']);
    if (!parsed.ok) return parsed.reply;
    const { decision_id: decision, scope_id: scope, reason, ticket_ref: ticket, valid_from: from, expires_at: until } = parsed.fields;
    if (!isUuid(decision) || !isUuid(scope) || !isText(reason, 2000) || !isText(ticket, 200) || !isTime(from) || !isTime(until)) return bad;
    const length = Date.parse(until) - Date.parse(from);
    if (length <= 0 || length > WAIVER_MAX) return bad;
    if (!known(decision) || !scopes.some((candidate) => candidate.id === scope)) return error(404, 'not found');
    const waiver: Waiver = { id: fresh(state), decision_id: decision, scope_id: scope, ticket_ref: ticket, valid_from: from, expires_at: until };
    state.waivers.push(waiver);
    return json(201, waiver);
  }

  if (path === '/v1/supersessions') {
    const parsed = parse(request, ['from_decision', 'to_decision', 'effective_at']);
    if (!parsed.ok) return parsed.reply;
    const { from_decision: from, to_decision: to, effective_at: at } = parsed.fields;
    if (!isUuid(from) || !isUuid(to) || !isTime(at) || from === to) return bad;
    if (!known(from) || !known(to)) return error(404, 'not found');
    if (state.superseded.has(from) || state.superseded.has(to)) return error(409, 'conflict');
    state.superseded.add(from);
    return json(201, { id: fresh(state), from_decision: from, to_decision: to, effective_at: at });
  }

  const period = /^\/v1\/decisions\/([^/]+)\/grandfather-period$/.exec(path);
  if (period) {
    const id = decodeURIComponent(period[1] ?? '');
    const parsed = parse(request, ['valid_from', 'valid_until']);
    if (!parsed.ok) return parsed.reply;
    const { valid_from: from, valid_until: until = null } = parsed.fields;
    if (!isTime(from) || (until !== null && (!isTime(until) || Date.parse(until) <= Date.parse(from)))) return bad;
    if (!known(id)) return error(404, 'not found');
    if (state.terms.has(id)) return error(409, 'conflict');
    state.terms.add(id);
    return json(201, { decision_id: id, valid_from: from, valid_until: until });
  }

  // The fingerprints of one repository (ADR-0121): after the grandfather terms of the decision, once for each
  // repository, and in a body of at most 1 MiB, which `parse` refuses with a 413 and stores nothing.
  const baseline = /^\/v1\/decisions\/([^/]+)\/baselines$/.exec(path);
  if (baseline) {
    const id = decodeURIComponent(baseline[1] ?? '');
    const parsed = parse(request, ['repo', 'fingerprints']);
    if (!parsed.ok) return parsed.reply;
    const { repo, fingerprints } = parsed.fields;
    if (!isUuid(id) || typeof repo !== 'string' || repo.length > 255 || !REPO.test(repo) || DOT_SEGMENT.test(repo)) return bad;
    if (!Array.isArray(fingerprints) || fingerprints.length < 1 || fingerprints.length > MAX_FINGERPRINTS) return bad;
    if (!fingerprints.every((digest) => typeof digest === 'string' && DIGEST.test(digest)) || new Set(fingerprints).size !== fingerprints.length) return bad;
    if (!known(id)) return error(404, 'not found');
    if (!state.terms.has(id) || state.baselined.has(`${id}|${repo}`)) return error(409, 'conflict');
    state.baselined.add(`${id}|${repo}`);
    return json(201, { id: fresh(state), decision_id: id, repo, fingerprint_count: fingerprints.length });
  }
  return error(404, 'not found');
}

/** A switch left out is off and a list left out is empty, as the control plane reads the request. */
function replacePolicy(request: FixtureRequest, now: Date, state: FixtureState): FixtureReply {
  const switches = ['allow_authoring_assist', 'allow_check_eval', 'allow_agent_proposal_relations', 'allow_decision_extraction'] as const;
  const parsed = parse(request, [...switches, 'advisory_repositories']);
  if (!parsed.ok) return parsed.reply;
  const repositories = parsed.fields.advisory_repositories ?? [];
  if (!Array.isArray(repositories) || switches.some((name) => !['boolean', 'undefined'].includes(typeof parsed.fields[name]))) return error(400, 'invalid query');
  const [assist, evaluate, relations, extraction] = switches.map((name) => parsed.fields[name] === true) as [boolean, boolean, boolean, boolean];
  state.policy = {
    allow_authoring_assist: assist,
    allow_check_eval: evaluate,
    allow_agent_proposal_relations: relations,
    allow_decision_extraction: extraction,
    advisory_repositories: repositories as string[],
    updated_at: now.toISOString(),
  };
  return json(200, state.policy);
}

export function respond(request: FixtureRequest, now: Date = new Date(), state: FixtureState = newFixtureState()): FixtureReply {
  const url = new URL(request.url, 'http://fixtures.invalid');
  const path = url.pathname;
  const query = url.searchParams;
  const signedIn = request.cookie.split(';').some((part) => part.trim() === `${SESSION_COOKIE}=1`);

  if (path === '/auth/providers' && request.method === 'GET') {
    return json(200, { providers: [{ id: 'dex', kind: 'oidc' }, { id: 'github', kind: 'github' }] });
  }
  if (path.startsWith('/auth/login/') && request.method === 'GET') {
    return { status: 303, headers: { Location: '/', 'Set-Cookie': `${SESSION_COOKIE}=1; Path=/; SameSite=Strict` } };
  }
  if (path === '/auth/logout' && request.method === 'POST') {
    return { status: 204, headers: { 'Set-Cookie': `${SESSION_COOKIE}=; Path=/; Max-Age=0` } };
  }
  if (path === '/auth/tenants') {
    const hasChoice = request.cookie.split(';').some((part) => part.trim() === `${CHOICE_COOKIE}=1`);
    const clearChoice = `${CHOICE_COOKIE}=; Path=/; Max-Age=0`;
    if (request.method === 'GET') {
      if (!hasChoice) return error(401, 'invalid_login', { 'Set-Cookie': clearChoice });
      return json(200, { tenants: FIXTURE_TENANTS, flow: 'browser' });
    }
    if (request.method === 'POST') {
      const parsed = parse(request, ['tenant_id']);
      if (!parsed.ok) return error(parsed.reply.status === 413 ? 400 : parsed.reply.status, 'invalid_request');
      const { tenant_id: tenantId } = parsed.fields;
      if (typeof tenantId !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(tenantId)) {
        return error(400, 'invalid_request');
      }
      if (!hasChoice) return error(401, 'invalid_login', { 'Set-Cookie': clearChoice });
      if (!FIXTURE_TENANTS.some((t) => t.id === tenantId)) {
        return error(403, 'forbidden', { 'Set-Cookie': clearChoice });
      }
      return json(200, { location: '/' }, { 'Set-Cookie': `${SESSION_COOKIE}=1; Path=/; SameSite=Strict` });
    }
    if (request.method === 'DELETE') {
      return { status: 204, headers: { 'Set-Cookie': clearChoice } };
    }
    return error(405, 'method_not_allowed', { Allow: 'GET, POST, DELETE' });
  }
  // The start of a sign-in with an invitation (ADR-0127). Like the server, it needs no session, it asks for the token in a
  // JSON body, and every token that is not open is one answer. The location is the stand-in sign-in of the fixtures.
  const invitation = /^\/auth\/invitation\/([^/]+)$/.exec(path);
  if (invitation) {
    if (request.method !== 'POST') return error(405, 'method_not_allowed', { Allow: 'POST' });
    const provider = decodeURIComponent(invitation[1] ?? '');
    if (!PROVIDERS.includes(provider)) return error(404, 'not_found');
    const parsed = parse(request, ['token']);
    // The sign-in answers a request it cannot read with its own code, and 400 for a body over the cap.
    if (!parsed.ok) return error(parsed.reply.status === 413 ? 400 : parsed.reply.status, 'invalid_request');
    const { token } = parsed.fields;
    if (typeof token !== 'string' || !TOKEN.test(token) || token !== OPEN_INVITATION) return error(403, 'unknown_invitation');
    return json(200, { location: `/auth/login/${provider}` });
  }
  if (!path.startsWith('/v1/')) return error(404, 'not found');
  if (!signedIn) return error(401, 'unauthorized', { 'WWW-Authenticate': 'Bearer realm="ipso"' });
  if (request.method === 'POST') return write(request, path, now, state);
  if (request.method === 'DELETE') return remove(path, now, state);
  if (request.method === 'PUT' && path === '/v1/llm-policy') return replacePolicy(request, now, state);
  if (request.method !== 'GET') return error(404, 'not found');
  const everyDecision = [...decisions, ...state.decisions];

  const allow = (...keys: string[]): FixtureReply | null => {
    const seen = new Set<string>();
    for (const key of query.keys()) {
      if (!keys.includes(key) || seen.has(key)) return error(400, 'invalid query');
      seen.add(key);
    }
    return null;
  };
  const need = (...keys: string[]): FixtureReply | null => (keys.every((key) => query.get(key)) ? null : error(400, 'invalid query'));
  const echo = { valid: query.get('valid') ?? now.toISOString(), known: query.get('known') ?? now.toISOString() };

  const matchesQuery = (d: Decision, q: string | null): boolean => {
    if (!q || !q.trim()) return true;
    const needle = q.trim().toLowerCase();
    const rec = d.body as Record<string, unknown>;
    const hay = [rec.title, rec.slug, rec.statement, ...(Array.isArray(rec.tags) ? rec.tags : [])]
      .filter((v): v is string => typeof v === 'string')
      .join(' ')
      .toLowerCase();
    return hay.includes(needle);
  };

  if (path === '/v1/decisions') {
    const refused = allow('q', ...TIMES, ...PAGED);
    if (refused) return refused;
    const filtered = everyDecision.filter((d) => matchesQuery(d, query.get('q')));
    return json(200, { ...echo, decisions: page(filtered, query) });
  }
  if (path === '/v1/decisions/health') {
    const refused = allow('q', 'repo', 'env', ...TIMES, ...PAGED);
    if (refused) return refused;
    const filtered = everyDecision.filter((d) => matchesQuery(d, query.get('q')));
    return json(200, { decisions: page(filtered, query).map((d) => decisionHealthOf(d, now)) });
  }
  const healthDetail = /^\/v1\/decisions\/([^/]+)\/health$/.exec(path);
  if (healthDetail) {
    const refused = allow('repo', 'env', ...TIMES);
    if (refused) return refused;
    const ref = decodeURIComponent(healthDetail[1] ?? '');
    const found = everyDecision.find((d) => d.id === ref || (d.body as Record<string, unknown>).slug === ref);
    return found ? json(200, decisionHealthOf(found, now)) : error(404, 'not found');
  }
  if (path.startsWith('/v1/decisions/')) {
    const ref = decodeURIComponent(path.slice('/v1/decisions/'.length));
    return allow(...TIMES) ?? json(200, { ...echo, decisions: everyDecision.filter((d) => d.id === ref || d.body.slug === ref) });
  }
  if (path === '/v1/exports/current') {
    const refused = allow();
    if (refused) return refused;
    const current = exportBody(state.held, now);
    return current ? json(200, current) : error(404, 'not found');
  }
  const archive = /^\/v1\/exports\/([^/]+)\/archive$/.exec(path);
  if (archive) {
    const current = exportBody(state.held, now);
    if (!current || current.id !== decodeURIComponent(archive[1] ?? '')) return error(404, 'not found');
    if (current.state !== 'ready') return error(409, 'conflict');
    return {
      status: 200,
      raw: EXPORT_ARCHIVE,
      headers: {
        'Content-Type': 'application/octet-stream',
        'Content-Disposition': `attachment; filename="ipso-export-${current.id}.age"`,
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
      },
    };
  }
  const one = /^\/v1\/exports\/([^/]+)$/.exec(path);
  if (one) {
    const current = exportBody(state.held, now);
    return current && current.id === decodeURIComponent(one[1] ?? '') ? json(200, current) : error(404, 'not found');
  }
  if (path === '/v1/invitations') return allow(...PAGED) ?? json(200, { invitations: page(open(state, now), query) });
  if (path === '/v1/scopes') return allow('known', ...PAGED) ?? json(200, { known: echo.known, scopes: page(scopes, query) });
  if (path === '/v1/waivers') return allow(...TIMES, ...PAGED) ?? json(200, { ...echo, waivers: page([...waivers(now), ...state.waivers], query) });
  if (path === '/v1/proposals') return allow(...PAGED) ?? json(200, { proposals: page(proposals(now).filter((p) => !state.answered.has(p.id)), query) });
  if (path === '/v1/agent-proposals') return allow(...PAGED) ?? json(200, { agent_proposals: page(agentProposals(now).filter((p) => !state.answered.has(p.id)), query) });
  if (path === '/v1/human-proposals') {
    const allHuman = [...humanProposals(now), ...state.humanProposals].filter((p) => !state.answered.has(p.id));
    return allow(...PAGED) ?? json(200, { human_proposals: page(allHuman, query) });
  }
  if (path === '/v1/check-proposals') return allow(...PAGED) ?? json(200, { check_proposals: page(checkProposals(now).filter((p) => !state.answered.has(p.id)), query) });
  if (path === '/v1/premise-reasons') {
    return allow(...PAGED) ?? json(200, { premise_reasons: page(premiseReasons(now).filter((reason) => !state.cleared.has(reason.id)), query) });
  }
  if (path === '/v1/llm-policy') return allow() ?? json(200, state.policy);
  if (path === '/v1/premise-hosts') return allow(...PAGED) ?? json(200, { premise_hosts: page(latestHosts([...premiseHostRows, ...state.hosts]), query) });
  if (path === '/v1/verdicts') {
    const refused = allow('repo', 'decision', 'known', ...PAGED);
    if (refused) return refused;
    const decision = query.get('decision');
    const repo = query.get('repo');
    const rows = verdicts(now).filter((v) => (decision === null || v.decision_id === decision || v.slug === decision) && (repo === null || v.repo === repo.toLowerCase()));
    return json(200, { known: echo.known, verdicts: page(rows, query) });
  }
  if (path === '/v1/advisory-verdicts') {
    const refused = allow('repo', 'decision', 'pull_number', 'assessment', ...PAGED);
    if (refused) return refused;
    const decision = query.get('decision');
    const repo = query.get('repo');
    const pullRaw = query.get('pull_number');
    const assessment = query.get('assessment');
    if (pullRaw !== null && !/^[1-9][0-9]*$/.test(pullRaw)) return json(400, { error: 'invalid query' });
    if (assessment !== null && !['complies', 'deviates', 'unclear'].includes(assessment)) return json(400, { error: 'invalid query' });
    const pullNumber = pullRaw === null ? null : Number(pullRaw);
    const rows = advisoryVerdicts(now).filter(
      (v) =>
        (decision === null || v.decision_id === decision) &&
        (repo === null || v.repo === repo.toLowerCase()) &&
        (pullNumber === null || v.pull_number === pullNumber) &&
        (assessment === null || v.assessment === assessment),
    );
    return json(200, { advisory_verdicts: page(rows, query) });
  }

  if (path === '/v1/audit/decisions') {
    return allow(...SUBJECT, 'valid', 'known') ?? need('repo', 'valid', 'known') ?? json(200, { decisions: decisions.slice(-3) });
  }
  if (path === '/v1/audit/merges') {
    const refused = allow(...SUBJECT, 'at', 'known', 'sha') ?? need('repo', 'at', 'sha');
    if (refused) return refused;
    const sha = query.get('sha') as string;
    if (!/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(sha)) return error(400, 'invalid query');
    // A commit that no stored run names is unknown, which is null and never an empty list (ADR-0124).
    const rows = verdicts(now).filter((v) => v.repo === (query.get('repo') as string).toLowerCase() && v.sha === sha.toLowerCase());
    return json(200, { decisions: decisions.slice(-2), verdicts: rows.length === 0 ? null : rows });
  }
  if (path === '/v1/audit/beliefs') {
    const refused = allow(...SUBJECT, 'valid', 'then', 'now') ?? need('repo', 'valid', 'then', 'now');
    if (refused) return refused;
    const now = decisions.find((d) => d.id === ids.useTls)!;
    const then = { ...now, version: 1, body: { ...now.body, status: 'accepted' } };
    return json(200, { added: [decisions.find((d) => d.id === ids.noEval)], removed: [decisions.find((d) => d.id === ids.postgresOnly)], changed: [{ id: ids.useTls, then, now }] });
  }
  if (path.startsWith('/v1/audit/supersessions/')) {
    const id = decodeURIComponent(path.slice('/v1/audit/supersessions/'.length));
    const refused = allow('known') ?? need('known');
    if (refused) return refused;
    if (id !== ids.legacyFtp && id !== ids.sftpOnly) return json(200, { links: [], versions: [] });
    return json(200, {
      links: [{ id: '0194f2a0-0000-7000-8000-000000000801', from: ids.legacyFtp, to: ids.sftpOnly, effective_at: '2026-06-01T00:00:00Z' }],
      versions: [
        { decision_id: ids.legacyFtp, version: 3, valid_from: '2025-01-01T00:00:00Z', valid_to: '2026-06-01T00:00:00Z' },
        { decision_id: ids.sftpOnly, version: 1, valid_from: '2026-06-01T00:00:00Z', valid_to: null },
      ],
    });
  }
  if (path === '/v1/audit/waivers') {
    const refused = allow('known', 'now') ?? need('known', 'now');
    if (refused) return refused;
    return json(200, { waivers: waivers(now).slice(0, 2).map(({ valid_from: _from, ...rest }) => rest) });
  }
  return error(404, 'not found');
}
