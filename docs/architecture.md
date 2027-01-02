# Control-plane architecture

## When you need this

**Situation:** Kate, a platform engineer in an online shop, asked for an export of the shop's decisions an hour ago. It still says `pending`, but every page of the web app works.

**Problem:** Kate doesn't know which process makes the export. Restarting everything could stop work that is running fine.

**Solution:** This page says which process does what, and what each one leaves in the database.

**Steps:**

1. Find who makes an export under [Background worker](#background-worker-internalworker). The API only stores the request, and the worker looks for requests every minute.
2. A request that waits longer usually means that no worker is running for the tenant.
3. Run `ipso-server probe` in the worker's container. The worker has no port, so the command reads its heartbeat file.
4. Start the worker. It finds the waiting request by itself.

## How the parts fit together

The `ipso-server` control plane stores decisions, enforces tenant boundaries and runs background jobs.

![Clients, API, worker and optional integrations around the shared PostgreSQL database](diagrams/control-plane.svg)

The API serves the web app and reads and writes decisions and audit data in PostgreSQL. The worker reads jobs from the same database and records results such as waiver notices. The optional GitHub App looks up installation bindings there. Engine checks run on the CI runner, which can send a verdict report to the API without uploading source code.

## Registry and audit (`internal/registry`, `internal/audit`)

- **Bitemporal registry:** Stores decision versions, the scope tree, and its closure table. `internal/registry` resolves in-force decisions for a repository, path, and environment.
- **Supersession and baselines:** Records supersessions (closing prior decisions) and violation fingerprint baselines per decision and repository.
- **Waivers:** Records scoped waivers of at most 90 days and marks matching failures as waived while both waiver and decision cover the valid time. `Notify` writes `ticket_ref` notices at 14, 3, and 0 days before expiry.
- **Audit queries:** `internal/audit` answers the five compliance audit questions via `GET /v1/audit/*`, scoped strictly to the token's tenant.

## Identities and access control (`internal/identity`, `internal/authn`, `internal/authz`, `internal/login`)

- **Principals and sponsors:** `identity.principal` stores humans and AI coding agents. Every agent requires a human sponsor in the same tenant, and database constraints reject agents as approvers of waivers or proposals.
- **Tamper-evident action log:** `identity.action_log` records principal actions with the responsible human in a per-tenant hash chain. Admins and auditors read it as JSON Lines via `GET /v1/audit-log` (up to 1,000 lines / ~1 MiB per page, paginated via `seq`) and verify integrity with `ipso-server audit-log verify` ([audit-log.md](audit-log.md)).
- **Token and role mapping:** `identity.login` maps OIDC issuer + subject to a principal via `identity.PrincipalFor`. `identity.role_binding` assigns one of seven roles tenant-wide or per scope subtree; the database rejects any role other than `agent` for agent principals ([roles.md](roles.md)).
- **Browser sign-in and invitations:** Enabled when `IPSO_PUBLIC_URL` and `IPSO_LOGIN_PROVIDERS` are set. `internal/login` supports Google, Microsoft, generic OIDC, and GitHub using PKCE, `state`, and nonce, creating new people only from an open admin invitation (`POST /v1/invitations`) ([login.md](login.md)). Sessions live in `identity.session` behind an 8-hour `HttpOnly; Secure; SameSite=Strict` `__Host-ipso-session` cookie with cross-origin state-change protection. ipso stores no passwords.

## Control-plane API and web app (`internal/api`, `web/`)

- **Routes and OpenAPI:** `internal/api` serves the OpenAPI 3.1 API ([api/openapi.yaml](../api/openapi.yaml)):
  - Reads: `POST /v1/resolve`, `GET /v1/decisions`, `/v1/decisions/{ref}`, `/v1/scopes`, `/v1/waivers` (bitemporal `valid`/`known`), `GET /v1/premise-reasons`, `GET /v1/premise-hosts`, review queues, and audit routes.
  - Verdicts: `POST /v1/verdicts` accepts GitHub Actions OIDC tokens; `GET /v1/verdicts` evaluates v2 report digests against recorded baselines ([verdicts.md](verdicts.md)).
  - Human-only writes: scopes, supersessions, grandfather periods, baselines, waivers, proposal and check-proposal approvals, premise clearances, and premise allowlist updates.
- **Guard and limits:** Every request runs through a single authn/authz guard (embedded offline Rego policy). Tenant and principal come strictly from the token (query params `tenant`/`tenant_id` return `400`). Writes and agent calls are transactionally logged to `identity.action_log` (failing closed if logging fails). Limits: 10s request deadline, 1 MiB body cap, 4 MiB response cap, 10 req/s (burst 20) per tenant per process. `GET /healthz` returns `204` outside the guard.
- **Startup checks (`--role=api`):** Verifies `internal/rls.Check`, confirms the `IPSO_TENANT_ID` row exists, fetches HTTPS OIDC discovery metadata, and refuses to start if `IPSO_MIGRATE_DATABASE_URL` is set.
- **Contract tests and web SPA:** Contract tests verify `api/openapi.yaml` matches mounted routes and integration traffic; `ci / pact` verifies the consumer pact in [api/pacts/ipso-web-ipso-server.json](../api/pacts/ipso-web-ipso-server.json). `web/` builds into `internal/webapp/dist/app` and is embedded by `go build` with a strict self-only CSP ([web-app.md](web-app.md)).

## Remote MCP (`internal/mcpremote`)

- Serves the shared `pkg/mcptools` contract over stateless Streamable HTTP (MCP `2026-07-28`) as an OAuth 2.1 resource server with Protected Resource Metadata (RFC 9728).
- Mounted on `--role=api` when both `IPSO_MCP_ISSUER` and `IPSO_MCP_RESOURCE_URL` are configured (off in local Compose because Dex does not support Client ID Metadata Documents).
- Enforces PKCE S256 + Client ID Metadata Documents at startup, separate read/propose scopes, audience separation from API tokens, role policy checks, action logging with human sponsor, 10s deadline, and a dedicated per-tenant rate limiter.
- Rejects `checks.evaluate` so repository code remains local.

## Background worker (`internal/worker`)

- Runs on River inside PostgreSQL (schema `river`, MPL-2.0 unmodified module allowed in `ci / licenses`) with no external broker. Opens no listener; writes a heartbeat file checked by `ipso-server probe`.
- Job payloads carry only the tenant ID; errors store only operation and SQLSTATE class. Because `ipso_app` owns no tables, River's reindexer is disabled (vacuum/reindex `river.river_job` operationally).
- **Jobs:**
  - `waiver_notices`: hourly + startup, deduplicated per tenant, writes due 14/3/0-day waiver expiry notices.
  - `premise_sweep` / `premise_probe`: hourly + startup, queues due probes (4 probe workers) via `pkg/premisecheck` against tenant-allowlisted hosts only; never sends auth/cookies, never stores response bodies, never mutates decision versions, and opens review reasons on `fail`.
  - `premise_prompt`: queued by `premise_sweep` for premises with `kind: prompt`, only when `IPSO_GATEWAY_CONFIG` is set (2 workers). It fetches the page under the same rules, sends its redacted text and the premise statement to a model, and records `fail` only with a quote found in the page word for word; anything else that is not a grounded `holds` is an `error`. It keeps the quote, the model, the prompt version and the digest, never the page, and never sends the text of a sensitive decision.
  - `tenant_export_sweep` / `tenant_export`: runs every minute to pick up queued tenant export requests and build encrypted export bundles.
  - `chat_digests`: hourly + startup, posts waiver and premise digests to allowlisted Slack/Teams webhooks when licensed (no-op in community builds; never names people or logs webhook URLs).

## Webhooks and Terraform run tasks

- **GitHub App (`ipso-server webhooks`):** Validates decision files on `pull_request` and `push` events (`ipso / decisions` check run), requires tenant installation bindings, unbinds on verified uninstall, and verifies exact App permissions (`checks:write`, `contents:read`, `metadata:read`, `pull_requests:write`) at startup. When `IPSO_GATEWAY_CONFIG` is set and the tenant turned `allow_decision_extraction` on in `llm.tenant_policy`, extracts pending decision proposals from merged PR discussions. See [github-app.md](github-app.md).
- **HCP Terraform run tasks (`ipso-server runtasks`):** Verifies HMAC signatures and evaluates plans in memory against a signed policy bundle ([hcp-terraform-run-task.md](hcp-terraform-run-task.md)). Logs hold only plan hashes and verdict counts.

## LLM gateway, proposals, and evals (`internal/llmgw`, `internal/proposals`, `internal/evals`)

- **Gateway (`internal/llmgw`):** Single outbound path for model calls, configured via JSON and `IPSO_LLM_*` env vars. Operator routes must be EU-resident (Mistral EU, Bedrock EU, or Azure OpenAI EU); tenant BYOK routes require explicit `allow_non_eu` if non-EU. Enforces monthly token budgets (`llm.usage`), secret/email redaction, JSON mode, bounded response tokens and timeouts up to 600s, ordered failover, no redirects, and zero prompt/response logging.
- **Proposals (`internal/proposals`):** Four-stage PR extraction pipeline (`classify`, `extract`, `dedupe`, `propose`) with outsider filtering, injection screening, secret redaction, system-prompt canary checks, and strict `pending`-only storage. Also drafts candidate `agent-edit` checks vetted with `pkg/rulecheck` and serves human-approved checks on `GET /v1/accepted-checks` for `ipso deliver`.
- **Evals (`internal/evals`):** Golden extraction (floors: 0.8 precision, 0.6 recall), prompt-injection red-team, check-drafting (floor: 0.9 proposed), template-choice (floors: 0.9 precision, 0.8 none), and proposal-relation (floors: 0.8 supersedes/conflicts precision, 0.9 valid) suites replayed deterministically in `go test ./...`, recorded live locally via `scripts/evals-local.sh` (llama.cpp), and recorded in `evals-provider` (production route on `main`) ([evals.md](evals.md)).
