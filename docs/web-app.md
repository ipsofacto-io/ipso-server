# Web app

## When you need this

**Situation:** On Monday morning James, a staff engineer and approver in an online shop, finds three drafts in the review inbox. A model found one in a pull request, and coding agents proposed two.

**Problem:** If James approves too quickly, a wrong rule applies to everyone. If nobody looks, a good one waits for weeks.

**Solution:** The inbox shows the drafts in one place, and only a person with the right role can answer.

**Steps:**

1. Open `/inbox` and read each draft.
2. Approve it with an owner, dates and scopes, or reject it. [Taking an action](#taking-an-action) says which role each answer needs.
3. If it replaces a decision in force, open the supersession form from the notice. The approval alone doesn't end the old decision.

## What the web app is

The web app is the browser view of the control plane: the registry, the review queues, the waivers and the audit questions, and the actions a person takes on them: approve or reject a draft or a drafted check, record a waiver, record a supersession, clear a premise review reason. An admin also turns decision extraction on or off, changes the premise allowlist, starts and downloads the export of the tenant, and invites people. It is a React, Vite and TypeScript single-page app in [web/](../web), built into the `ipso-server` binary and served by the `api` role.

## What it shows

| Path | View |
| --- | --- |
| `/decisions` | The decisions in force, with their state, owner, criticality and review date. Filter the ones loaded, and ask for another valid or known time. |
| `/decisions/{id}` | One decision: its record, scope, checks, premises and sources, the CI verdicts reported on it, each as the recorded waivers and the recorded baseline read it, with the day a covering waiver ends and what the run reported beside it when the two differ, and the decision that replaced it when it is superseded. It links to the forms to record a waiver for it and to supersede it. |
| `/scopes` | The scope tree. |
| `/inbox` | The three review queues: decisions a model found in pull requests, decisions your coding agents proposed, and checks drafted for a decision. A draft of the first two has Approve and Reject, and so has a drafted check, which records the answer only. After approving a draft that a model said replaces a decision in force, the notice links to the supersession form, filled in. |
| `/waivers` | The waivers in force, in words: "Expires in 3 days". |
| `/premises` | The open review reasons of the premises, each with the fail that opened it, shown as text (the URL, then the pointer and the expected and observed values of a JSON probe, or the quote of a prompt probe with its AI-generated model label), and the hosts a premise probe may dial. A reason has Clear, and a host has Withdraw or Allow again, with a field to allow a host. |
| `/waivers/new` | The form to record a waiver. `?decision=` names the decision. |
| `/supersessions/new` | The form to record a supersession and the grandfather terms of the new decision. `?from=` names the decision that ends, `?to=` the one that replaces it, and `?at=` a time still to come that it starts from. |
| `/baselines/new` | The form to record the baseline of one repository for a decision that has grandfather terms, from the file that `ipso baseline export` writes. `?decision=` names the decision. |
| `/export` | The export of the tenant, for an admin: a field for one age public key, the state of the export (pending, running, ready, failed) and its expiry, and the download of the archive once it is ready. A person without the role reads the refusal and no form. |
| `/invitations` | The invitations of the tenant, for an admin who is a person: a form for a name and one role, the link of the new invitation shown once with a way to copy it, the open invitations without a token, and Revoke. A person without the role reads the refusal and no form. |
| `/audit` | Five audit queries cover which decisions applied, what changed, what applied at merge time, which decisions superseded others and which waivers expire soon. The fields are in the address, so an answer can be shared. The merge question takes the merge commit and shows the verdicts that CI runs stored for it, read as on the decision page. A commit that no stored run names reads as unknown, never as clean. |
| `/extraction` | Whether ipso reads merged pull requests and tickets of the tenant to propose decisions: on or off, when the model settings last changed, and what is sent when it is on. Every role can read it. |
| `/signin` | The sign-in. Any call the server refuses with 401 ends here. |
| `/invitation` | The page an invitation link opens. It takes no session. It reads the token from the fragment of the link, removes it from the address at once, lists the providers, and posts the token to the server when the person picks one, which answers where to send the browser. It says in words that an invitation was used, withdrawn or has expired, and that the server asks to wait. A link with no whole token asks for the link again. |

Use the CLI to import decisions and compile them into checks. The API has no routes for these operations. Delivering an accepted check to a repository, running a premise probe on demand, creating a scope and changing the role of a person are not in the app either.

## Taking an action

Each action requires a browser session and a role that covers the scopes shown below.

| Action | Where | Route | Who |
| --- | --- | --- | --- |
| Approve a draft | A card of the inbox | `POST /v1/proposals/{id}/approval` or `POST /v1/agent-proposals/{id}/approval` | Approver or decision owner, over every scope the decision names |
| Reject a draft | A card of the inbox | the same, with `{"outcome":"rejected"}` | Approver or decision owner over the whole tenant |
| Approve or reject a drafted check | A card of the inbox | `POST /v1/decisions/{decisionID}/check-proposals/{id}/approval` | Approver or decision owner, over every scope of the decision the check is for, for either outcome |
| Clear a premise review reason | A card of `/premises` | `POST /v1/decisions/{decisionID}/premises/{premiseID}/clearance` with `{}` | Decision owner, over every scope of the decision |
| Allow or withdraw a host | `/premises` | `POST /v1/premise-hosts` with `{"host":...,"allowed":...}` | Admin |
| Turn decision extraction on or off | `/extraction` | `PUT /v1/llm-policy` with the whole policy | Admin who is a person |
| Record a waiver | `/waivers/new` | `POST /v1/waivers` | Approver or decision owner over the scope of the waiver |
| Record a supersession | `/supersessions/new` | `POST /v1/supersessions`, then `POST /v1/decisions/{id}/grandfather-period` for the new decision | Decision owner over every scope of both decisions |
| Record a baseline | `/baselines/new` | `POST /v1/decisions/{decisionID}/baselines` | Decision owner over every scope of the decision |
| Invite a person | `/invitations` | `POST /v1/invitations` with `{"name":...,"role":...}` | Admin who is a person |
| Revoke an invitation | A card of `/invitations` | `DELETE /v1/invitations/{id}` | Admin who is a person |

A coding agent cannot take any of these: the role policy refuses it before the server reads the request, and a browser session always belongs to a person. No route says what role a person holds, so the app shows every action to every signed-in person and says in words, after the call, when no role allows it. Nothing is optimistic: the queue reads again after a write, a draft leaves it only if the server answered, and a 409 says that someone answered first.

An approval writes the decision as an EDR with all sixteen keys of draft 0.2, so a verdict, the detail view and the MCP tools read it the way they read any other. The person gives the owner (`team:name`), the slug, the dates, the criticality, a source link and the scopes. The draft's statement and rationale have no key in the EDR and stay with the proposal. When a relation hint of the draft says it replaces a decision in force, the notice after the approval offers the supersession form for each such decision, with the AI-generated label of the hint. The approval itself supersedes nothing, and nothing more is recorded until the person sends that form. The offer is in the notice only, so it is gone once the person leaves the page or another answer replaces the notice. A waiver lasts at most 90 days, and the form says so before it sends. A supersession closes the old decision at the instant given, and no route removes it, so the form says that above the button. The grandfather terms say how long a recorded baseline counts: none, no end, or a deadline. When the supersession is recorded and the terms are refused, the page says so and sends only the terms again.

A baseline is recorded from the decision, one repository at a time, with the file that `ipso baseline export <EDR id>` writes in the checkout. The file holds the fingerprints and no salt, so the page never sees what the repository keeps. The page refuses a file made for another decision, a fingerprint that is not 64 lowercase hexadecimal characters, and a baseline that does not fit the 1 MiB of a request, about 15,600 fingerprints, before it sends anything. A decision has one baseline for a repository, the app cannot change or remove it, and the page says so above the button. A recorded baseline is applied to the verdicts of a CI run when they are read, and the decision page shows the reading.

A drafted check has no form, because the answer is an outcome and writes no decision: each outcome is one confirmation and one request, and the confirmation says that the answer is recorded once. An approved check reaches a repository only when someone runs `ipso deliver` there, with the answer of `GET /v1/accepted-checks`, and a rejected rule is not drafted again for the same version of the decision.

The premises page reads `GET /v1/premise-reasons` and `GET /v1/premise-hosts`, which every role may read, so the menu always has the entry. A reason is shown with the fail that opened it as the evaluation stored it, and the observed value came from a public URL, so it is shown as text and never as markup. A clearance is one confirmation and one request, and it records that an owner looked: it does not change the decision, and a later fail opens a new reason. An allow and a withdraw are one request each with no confirmation, because each undoes the other, and a withdrawn host stays listed so it can be allowed again. The field checks a host the way the server does (a DNS name in lowercase ASCII, in punycode when it is not, never an address) before it sends, and the form and the host actions are shown only when the read of the allowlist was not refused.

The decision extraction page reads `GET /v1/llm-policy`, which every role may read, so a person who comments on pull requests can see whether the comments are read. Turning it on asks for a confirmation that says what will be sent. `PUT /v1/llm-policy` replaces the whole policy, so the page reads it again right before the write and sends the other settings back as they are. If two admins save in the same moment, the last one wins. The page changes no other setting of the policy. See [github-app.md](github-app.md#turn-extraction-on-for-a-tenant).

Every action sends only the body. The tenant, the principal and the approver come from the session cookie, and a key for any of them is a 400.

### The export

Only a human admin can export the tenant. The app reads `GET /v1/exports/current` once when a session starts and shows the entry "Export" after any answer but a 401 or a 403. The page opens with the same read, so it survives a reload and a second admin finds the export that is under way. It reads again every five seconds while the export is pending or running.

The key field takes one age public key. A private key (it starts with `AGE-SECRET-KEY-`) is never sent: the field is cleared and the page says so. Every other check is the server's, and a key it cannot read shows its 400 in words and is never quoted. The download is a link to `/v1/exports/{id}/archive` that opens in a new tab, where the attachment header makes the browser save the file, so the page never holds the archive. The page holds a public key and an export id and nothing else of the export.

A decision is shown in the brand's four states, always with a word and an icon: Verified, Verifying, Needs review and Rejected. A proposed decision is Verifying with a "Pending approval" label, and a superseded or deprecated decision is a plain label. The color of Verified is used for nothing else.

### The invitations

Only a human admin can manage invitations. The app reads `GET /v1/invitations?limit=1` once when a session starts and shows the entry "Invitations" after any answer but a 401 or a 403. The page opens with its own read and tells the menu what it found, so it survives a reload and a second admin sees the invitations the first one made. A 403 on the page shows the refusal in words and no form, and signs nobody out.

The form takes a name and one of the six roles a person may hold, over the whole tenant, and sends only those two: the tenant and the inviter come from the session. The name is checked as the database checks a principal's name (1 to 200 characters, no control character, a space at either end dropped), and `agent` is not offered, because an agent is never invited. A 409 says in one sentence that either browser sign-in is not set up or the tenant already holds 1000 open invitations, because the server answers both the same way.

The answer to create is the only place the link exists, because the server keeps the SHA-256 of the token and never the token. The app shows it in a read-only field with "Copy the link" and "Hide the link", and says that it is shown once, that whoever opens it and signs in first becomes that person with that role, and that ipso sends no email. The link is text and never an anchor, so opening it in this browser cannot start a sign-in as the person it was made for. It lives in the state of the form and nowhere else: not in the list, the address, `localStorage` or `sessionStorage`, and a person who leaves the page loses it, and revokes the invitation and makes another. The list shows the name, the role, when it was made, when it expires, and the id of the admin who made it, and never a token. Revoke asks once, because the link stops working at once and cannot be made to work again, and a 404 says that the invitation was used, revoked or has expired and reads the list again.

## How it is served

`internal/webapp` embeds the build (`internal/webapp/dist/app`) and serves it at every path that is not the API's (`/v1/`) or the sign-in's (`/auth/`). A path of a file in the build is that file (the text files gzipped once at start and sent to a client that accepts it), a path under `/assets/` or with a file extension that is not there is a 404, and any other path is the page, because the app draws the view from the address. A binary built without the web app (`go build` with no `npm run build` before it) still serves the API, and `/` says the app is not built in.

Every answer of the app carries this policy and these headers:

```text
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin
X-Frame-Options: DENY
```

The policy lets a page load and call only its own origin, so the page has no inline script or style and the fonts are served from the app (`@fontsource`, SIL Open Font License) and not from Google Fonts. HSTS belongs to the TLS front of a deployment.

## Signing in

The app authenticates with the session cookie alone: the page and the API are one origin, the cookie is HttpOnly and SameSite=Strict, and a request that could change state from another origin is refused by the server. The app holds no token and sends no tenant, because the tenant is the one the process serves. `GET /auth/providers` lists the providers the server is configured with, so the sign-in page links to `/auth/login/{id}`. A 401 sends the person to the sign-in, a 429 only says to try again, and a 403 says no role of the person allows it and to ask a tenant admin for one.

A browser that is refused at the callback is sent to the sign-in page, which says why. A client that does not ask for HTML still gets the JSON of `/auth`.

## Develop

Node 24 and npm. Everything is in [web/](../web):

```sh
cd web
npm ci
npm run fixtures     # the app over a stand-in API, no database and no identity provider
npm run dev          # the app on :5173, proxying /v1 and /auth to the Compose stack on :8080
npm run typecheck
npm test
npm run build        # writes internal/webapp/dist/app, which go build embeds
```

`npm run fixtures` serves records from [web/fixtures](../web/fixtures) with the rules of the real API that a client can break (a 401 without a session, a 400 for a query key a route does not list or a body key it does not list, a 90-day limit on a waiver, a draft or a drafted check answered once, a review reason cleared once, a host that must be a DNS name). A write changes what it serves until it stops, so an answered draft or drafted check leaves its queue and a cleared reason leaves the premises page. It does not play the role policy: every person may write there. It plays the export routes too: an export asked for there is pending for a few seconds, then running, then ready, and the download is a small stand-in file, so the whole flow can be seen at `/export`. It plays the invitation routes as well: an invitation made there shows its link once, is listed without a token, lasts seven days, and is gone when revoked, and at most 1000 are open at once, so the whole flow can be seen at `/invitations`. Opening `/auth/login/dex` signs in there, and `POST /auth/logout` signs out. `npm run dev` needs a session on the stack: sign in at `http://localhost:8080/auth/login/dex` once ([local-stack.md](local-stack.md)), and `http://localhost:5173` shares the cookie, because a cookie does not name a port.

`npm ci` runs no install script (`web/.npmrc`). The types of the API are generated from [api/openapi.yaml](../api/openapi.yaml) into `web/src/api/schema.d.ts` with `npm run api:types`, and `npm run api:check` fails when the committed file is behind the document.

## The contract

The web app writes its own contract. `npm run test:pact` plays each call of `web/src/api/calls.ts`, the writes included, against a Pact mock server and writes [api/pacts/ipso-web-ipso-server.json](../api/pacts/ipso-web-ipso-server.json), and the Go provider test verifies it against the handler on PostgreSQL. `ci / pact` fails when the committed file differs from what the tests write. Change a call, run `npm run test:pact`, and commit the file. A write changes what the provider holds, so each provider state of a write seeds its own rows and returns their ids (`internal/api/pact_provider_integration_test.go`), and the interaction names them with `fromProviderState`.

## Brand assets

The app builds from a pinned copy of the brand assets in `web/src/brand` and the favicon, app icons and manifest in `web/public`. It does not fetch assets at build time. Update these files from the source together and record the revision in `web/src/brand/PROVENANCE.md`. The app supplies its own fonts, so the copy excludes `styles/fonts.css`.

Use the supplied wordmark, not a typed substitute. The cursor blinks only while a request is in flight. Never use the mascot alone to indicate state. In running text, write the name in plain lowercase as "ipso".

## Checks

`ci / web` installs, typechecks, runs the unit tests, checks the API types, builds, and then has the Go handler read the build it made. `ci / licenses` also checks the licenses of the packages that ship in the app (the ones that are not dev dependencies). `ci / compose` asks the stack through its front for the page, a view by its address, the files of the build and the headers, and checks that the API and the sign-in answer as before.
