# Roles

## When you need this

**Situation:** James, a staff engineer in an online shop, is on a train and asks Kate to approve a draft. Kate, the platform engineer, is the admin of the control plane.

**Problem:** The API answers 403 `{"error":"forbidden"}`. It doesn't say which role is missing, and Kate thought an admin could do everything.

**Solution:** The tables on this page say which role takes which action. An admin manages people and structure, and doesn't approve.

**Steps:**

1. Find the approval under [The write routes](#the-write-routes). It needs `approver` or `decision-owner`.
2. Compare it with your role under [The seven roles](#the-seven-roles).
3. Ask somebody who holds that role for every scope the decision names.
4. If nobody does, an admin [grants the role](#bind-and-revoke) to the right person.

## How a call is checked

Every route of the control plane API and every call of remote MCP asks a role policy before it runs. The policy is Rego, embedded in the binary from [internal/authz/policy.rego](../internal/authz/policy.rego) and compiled when the process starts, with no network and no clock. A policy that does not compile stops the process. Authentication still decides who calls. The policy decides what that principal may do.

A principal holds a role through a row of `identity.role_binding`. A principal with no binding is refused every route with 403 `{"error":"forbidden"}`, the same answer as a token that speaks for no principal, and the answer says nothing about the resource. The server logs one line with the tenant, the principal, the operation and the action.

## The seven roles

| Role | Reads the registry, queues and verdicts | Reads the audit routes | Proposes | Approves, waives | Supersedes, writes premises | Writes scopes | Allowlist, people, export |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `viewer` | yes | | | | | | |
| `contributor` | yes | | yes | | | | |
| `decision-owner` | yes | | yes | yes | yes | yes | |
| `approver` | yes | | yes | yes | | | |
| `admin` | yes | yes | | | | yes | yes |
| `auditor` | yes | yes | | | | | |
| `agent` | yes | | yes | | | | |

The table covers writes such as approving drafted checks, inviting people, changing or revoking roles and exporting the tenant. The five `GET /v1/audit/*` routes and `GET /v1/audit-log` need `auditor` or `admin`. Reading invitations, role bindings, agent pins and exports needs `admin`. Every other read, and the MCP tools, need any role. Proposing over MCP needs `contributor`, `decision-owner`, `approver` or `agent`.

An admin manages people and structure and does not approve or waive, so the person who grants a role is not the person who approves a decision.

## Agents

A principal of kind `agent` holds the `agent` role and nothing else, and a person never holds it. The database refuses any other binding, and the policy also refuses an agent every action that needs a person, whatever it holds.

A principal of kind `operator` is the reserved principal an operator command names. It holds no role and no login, and the database refuses both.

## Scopes

A binding has no scope, which covers the whole tenant, or one scope, which covers that node of the scope tree and every node below it. When a scope moves under another parent, its coverage moves with it.

Only `contributor`, `decision-owner`, `approver` and `agent` may be bound to a scope. Reads, audit and administration are tenant-wide, so a scope on a `viewer`, an `auditor` or an `admin` would promise a narrowing the server does not enforce, and the database refuses it.

A scoped action, such as approving a decision, is allowed only when every scope the decision names is covered by a binding of a role that grants it. A decision with one scope outside the binding is refused whole.

A scope that is still bound cannot be retired, and the API answers 409. Remove the bindings on it first.

## The write routes

Every write is an action only a person takes, so an agent is refused all of them whatever it holds. A binding to a scope covers the scoped actions only at that scope and below it, and a call that names several scopes needs every one of them covered. The scopes a call names are the ones in this table, and a decision the tenant has no row for is covered only by a binding over the whole tenant.

| Route | Action | Roles | Scopes the binding must cover |
| --- | --- | --- | --- |
| `POST /v1/scopes` | `scope.write` | decision-owner, admin | the parent, or the whole tenant for an org |
| `PUT /v1/scopes/{id}/parent` | `scope.write` | decision-owner, admin | the scope and its new parent |
| `DELETE /v1/scopes/{id}` | `scope.write` | decision-owner, admin | the scope |
| `POST /v1/supersessions` | `decision.supersede` | decision-owner | every scope of both decisions |
| `POST /v1/decisions/{decisionID}/grandfather-period` | `decision.supersede` | decision-owner | every scope of the decision |
| `POST /v1/decisions/{decisionID}/baselines` | `decision.supersede` | decision-owner | every scope of the decision |
| `POST /v1/waivers` | `waiver.record` | approver, decision-owner | the waiver's one scope |
| `POST /v1/decisions/{decisionID}/premises/{premiseID}/clearance` | `premise.write` | decision-owner | every scope of the decision |
| `POST /v1/premise-hosts` | `allowlist.write` | admin | none, the action is tenant-wide |
| `POST /v1/proposals/{id}/approval` and `POST /v1/agent-proposals/{id}/approval` | `decision.approve` | approver, decision-owner | an approval: every scope of the decision it writes. A rejection: the whole tenant |
| `POST /v1/decisions/{decisionID}/check-proposals/{id}/approval` | `decision.approve` | approver, decision-owner | every scope of the decision the check is for, for an approval and a rejection alike |

The approver of a waiver or an approval is the authenticated person and is never in the body. An approval writes the first version of the decision in the same transaction, so a decision version exists only through the approval of a person. The answer to a drafted check writes no decision and leaves the check pending in its table, and a scoped approver may give it, a rejection too, for a decision inside its scope. A premise evaluation, a review reason and a waiver notice are not routes: the worker writes them. Each write is logged with the person's id in the same transaction, in `identity.action_log`, which is the hash chain of [docs/audit-log.md](audit-log.md).

## The export routes

Only an `admin` who is a person takes the action `tenant.export`. It is tenant-wide and names no scope, so a binding to a scope never covers it, and every other role, an agent included, is refused with the same plain 403. A refusal stores nothing and logs nothing.

| Route | Action | Roles |
| --- | --- | --- |
| `POST /v1/exports` | `tenant.export` | admin |
| `GET /v1/exports/{id}` | `tenant.export` | admin |
| `GET /v1/exports/{id}/archive` | `tenant.export` | admin |

Starting an export and downloading one are logged with the person's id in `identity.action_log`. How an export is made and kept is in [docs/tenants.md](tenants.md#export-through-the-api).

## The invitation routes

Only an `admin` who is a person takes the action `principal.manage`. It is tenant-wide and names no scope, so a binding to a scope never covers it, and every other role, an agent included, is refused with the same plain 403. A refusal stores nothing and logs nothing.

| Route | Action | Roles |
| --- | --- | --- |
| `POST /v1/invitations` | `principal.manage` | admin |
| `GET /v1/invitations` | `principal.manage` | admin |
| `DELETE /v1/invitations/{id}` | `principal.manage` | admin |

An invitation names the person and one role the person may hold, so never `agent`, over the whole tenant. A person who signs in with it is bound to that role, and a role on a scope is bound afterwards ([below](#bind-and-revoke)). Creating and revoking one is logged with the admin's id, and using one is logged with the new person's id: the subject holds the id of the invitation and its role and never the name or the token. How an invitation is made and used is in [docs/login.md](login.md#invite-a-person).

## The audit log route

| Route | Action | Roles |
| --- | --- | --- |
| `GET /v1/audit-log` | `audit.read` | auditor, admin |

Only an `auditor` or `admin` can read the log, just as for the five audit queries. Agents cannot read it. The route is tenant-wide and takes no scope. Reading the log writes no entry. The format of a line and how to check a chain are in [docs/audit-log.md](audit-log.md).

## Bind and revoke

`ipso-server tenant create --person …` binds the first person of a tenant as `admin` ([docs/tenants.md](tenants.md)). A person is added with an invitation ([docs/login.md](login.md#invite-a-person)). An admin changes the roles of a person or an agent through the API.

Only an `admin` who is a person takes these routes. The action is `principal.manage`, the same one as the invitations, so it is tenant-wide and an agent is refused with the same plain 403. A refusal stores nothing and logs nothing.

| Route | Action | Roles |
| --- | --- | --- |
| `POST /v1/role-bindings` | `principal.manage` | admin |
| `GET /v1/role-bindings` | `principal.manage` | admin |
| `DELETE /v1/role-bindings/{id}` | `principal.manage` | admin |

A grant names the principal and one role, and a scope when the role may be bound to one. Omit the scope to cover the whole tenant. A principal or a scope of another tenant is 404. A role the principal's kind cannot hold, a scope on a `viewer`, an `auditor` or an `admin`, an unknown role, and a binding the tenant already has are a client error and store nothing. A binding is never updated: change a role by granting the new one and revoking the old one. The server reads the bindings on every request, so a change applies to the next call.

A revoke of the only admin is 409 and the binding stays, so the API cannot leave a tenant with nobody who can grant a role. Grant `admin` to someone else first, and then revoke. `tenant create` binds an admin again when a tenant has none. Each grant and each revoke is logged with the admin's id. The subject names the principal, the binding, the role and the scope, and never a name.

The application role can still insert and delete a binding with SQL. That path does not refuse to remove the last admin. The API is the one that does.
