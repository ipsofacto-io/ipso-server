# GitHub App

## Context

Tom, a backend developer in an online shop, moves the review date of a decision to next summer. It's one line in a Markdown file. Tom types `30-06-2027`, the way dates are written in the office, and a colleague approves the pull request without looking twice.

## Problem

ipso reads dates as `2027-06-30`, so the file is no longer a valid decision. Nobody notices at the merge. The next morning `ipso check` fails on that file in the CI of every pull request, and people who never touched it have to find out why.

## Before you start

Registration is in the browser, under the organization's GitHub Apps settings. Use the settings in [Register the App](#register-the-app). The service reads them back at start and refuses to run on any other permission set.

## Solution

`ipso-server webhooks` is the service behind the ipso GitHub App. It validates the decision files a pull request changes and annotates the invalid ones in the `ipso / decisions` check run, before the merge.

![One pull request branches into GitHub App validation and CI engine checks](diagrams/github-app.svg)

The App and a CI workflow can check the same pull request independently. The App does not run engine checks. To check the code or a plan against the decisions, run [`ipso-action`](https://github.com/ipsofacto-io/ipso-action) in CI.

### 1. Kate: install the App

Kate, the platform engineer, [registers the App](#register-the-app), installs it on the organization and [binds the installation](#bind-an-installation-to-its-tenant) to the shop's tenant. Then Kate [runs the service](#run-the-service). The repositories need no workflow file for this.

### 2. Tom: read the failed check

Tom opens the pull request, and `ipso / decisions` fails on it with an annotation on the decision file. `ipso check` finds the same mistake on Tom's machine:

```text
docs/decisions/unit-tests-ran.md: /review_by: '30-06-2027' does not match pattern '^(?:[0-9]{4})-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])$'
```

### 3. Tom: fix the date

Tom writes `2027-06-30` and pushes. The check runs on the new commit and passes, and the colleague merges a decision that still works. Kate makes `ipso / decisions` a required check in the branch rules, because on its own a failed check doesn't stop a merge.

### What the service may read and write

For each delivery, `ipso-server webhooks` uses the application database role to look up the tenant that owns the installation. An installation that no tenant owns starts nothing, and the App runs only with the permissions listed below. So the service never reads or writes a repository that no tenant owns. If you configure an LLM gateway, the service also records decision proposals and token usage for that tenant.

### Register the App

Registration happens in the browser, under the organization's **Settings > Developer settings > GitHub Apps > New GitHub App**. Use exactly these settings. The service reads them back at start and refuses to run on any other permission set.

| Setting | Value |
| --- | --- |
| Webhook URL | `https://<host>/webhooks/github` |
| Webhook secret | At least 32 random bytes |
| Repository permission: Checks | Read and write |
| Repository permission: Contents | Read-only |
| Repository permission: Metadata | Read-only |
| Repository permission: Pull requests | Read and write |
| Subscribe to events | Pull request, Push |
| Where can this App be installed | Only on this account, while it is in the sandbox |

Do not add any other permissions. The service rejects both missing and extra permissions at startup.

Then generate a private key and keep it in your secret store.

### Bind an installation to its tenant

A delivery names an installation and no tenant, and the service takes the tenant from the database and never from the payload. An installation that no tenant owns is refused with 403 and starts nothing. After the App is installed on an account, find the installation id in the URL of its settings page (`https://github.com/settings/installations/<id>` for a user account, `https://github.com/organizations/<org>/settings/installations/<id>` for an organization), and bind it:

```sh
IPSO_DATABASE_URL=postgres://ipso_app:...@db.example/ipso \
IPSO_GITHUB_APP_ID=<app id> \
IPSO_GITHUB_APP_PRIVATE_KEY="$(cat app.pem)" \
ipso-server tenant bind-installation --tenant <tenant id> --installation <id> --account <login>
```

The command asks GitHub, as the App, which account the installation is on, and binds nothing unless it belongs to this App and its account is the `--account` you gave. An installation belongs to one tenant: a second tenant's bind is refused, and binding the same pair again changes nothing. A tenant may hold several installations. `ipso-server tenant offboard` removes a tenant's bindings, and the service removes the binding of an installation that its account uninstalls. A delivery that GitHub refused before the bind can be redelivered from the App's advanced settings. The same binding decides which tenant the verdicts of a CI job are stored under ([docs/verdicts.md](verdicts.md)).

### Run the service

```sh
IPSO_DATABASE_URL=postgres://ipso_app:...@db.example/ipso \
IPSO_GITHUB_APP_ID=<app id> \
IPSO_GITHUB_APP_PRIVATE_KEY="$(cat app.pem)" \
IPSO_GITHUB_WEBHOOK_SECRET=<secret> \
ipso-server webhooks
```

| Variable | Meaning |
| --- | --- |
| `IPSO_DATABASE_URL` | The database, as the application role. The service refuses to start as a superuser, a role that bypasses row-level security, or a table owner, when the migration credential is also set, or when the database was not migrated |
| `IPSO_GITHUB_APP_ID` | The numeric App ID |
| `IPSO_GITHUB_APP_PRIVATE_KEY` | The private key as PEM, PKCS#1 or PKCS#8 |
| `IPSO_GITHUB_WEBHOOK_SECRET` | The webhook secret, at least 32 bytes |
| `IPSO_LISTEN_ADDR` | Listen address, `:8080` by default |
| `IPSO_GATEWAY_CONFIG` | Optional. The path of the LLM gateway configuration, a JSON file. When it is set, a merged pull request of a tenant that [turned decision extraction on](#turn-on-decision-proposals) is turned into decision proposals, and the open pull requests of the repositories a tenant opted in get llm-advisory checks. Without it no discussion or diff is read and no model is called. The service stops at start when the file is wrong or a route's key is missing |
| `IPSO_LLM_<NAME>` | The key of one route, named by the `key_env` of that route in the file. The file holds no key |

The listener speaks plain HTTP, so put TLS and a rate limit in front of it. `GET /healthz` answers 204. It says nothing about GitHub.

### Turn on decision proposals

A merged pull request can leave pending decision proposals in the inbox of its tenant. It takes two people: the operator gives the service a model, and an admin of the tenant turns extraction on. With only one of the two, no comment is read and no model is called.

#### Give the service a model

Set `IPSO_GATEWAY_CONFIG` to a file like this one, and the key of each route in the variable it names:

```json
{
  "routes": [
    {"name": "mistral", "provider": "mistral", "model": "mistral-medium-latest", "key_env": "IPSO_LLM_MISTRAL"}
  ],
  "default": ["mistral"],
  "monthly_tokens": 2000000
}
```

The routes you list must be EU-resident, and a tenant can bring its own under `tenants`. The service needs the migrations applied, because the gateway keeps each tenant's monthly budget in `llm.usage`. The webhooks process then holds the keys of your routes, calls them from the internet-facing process, and writes `proposals.proposal` and `llm.usage` as the application role.

#### Turn extraction on for a tenant

Extraction sends what people wrote to a model, so it is off for every tenant until an admin of that tenant turns it on. Tell the people whose comments it reads first. The admin opens **Compliance**, then **Decision extraction** in the web app, or sets `allow_decision_extraction` with `PUT /v1/llm-policy` on the api role. That call replaces the whole policy, so send every field that `GET /v1/llm-policy` returned except `updated_at`. A request that leaves the field out turns extraction off. A coding agent can never change it, every role can read it, and each change is in the [action log](audit-log.md) with the person who made it.

The setting covers merged pull requests and the tickets that a connected tracker labels as decisions. It does not cover llm-advisory checks, drafted checks or prompt premises, which have their own rules. When it is off:

- A merged pull request mints no token, and none of its comments is read or sent.
- A labeled ticket is not sent. The status of a ticket already linked to a decision still updates.
- The proposals already in the inbox stay there for review.

The service reads the setting when a pull request merges and again right before each request to a model, a fallback route included, so once it is off, a job that is already running sends nothing more. If the setting cannot be read, nothing is sent.

> **Upgrading:** earlier versions extracted for every tenant once `IPSO_GATEWAY_CONFIG` was set. After the migration, extraction stops for all tenants until an admin of each one turns it on. A pull request merged in the meantime is not read later by itself. To read it, redeliver its `pull_request` event from the App's advanced settings.

#### What happens when a pull request merges

When a pull request merges, the service reads its body, conversation comments, review summaries, and review comments with a token limited to `pull_requests:read` and `metadata:read` for that repository. Only the comments of owners, members, and collaborators that read as a decision, hold no injection marker, and link to this pull request go to the model, with secrets and email addresses redacted. Each valid answer becomes a proposal that can only be pending, with the link of the comment it came from. A person reviews it in the inbox (`GET /v1/proposals` on the api role), and nothing here approves one.

The job runs on two workers of its own, so a slow model never delays a check run, and it is bounded to 15 minutes. A job that fails, such as one over the tenant's budget or one whose routes are all down, is forgotten, and a redelivery from the App's advanced settings runs it again. The comments already turned into proposals are not sent again. The log of a finished job holds counts only.

### Turn on llm-advisory checks

A decision can carry an `llm-advisory` check, which no engine can codify. With `IPSO_GATEWAY_CONFIG` set, the service evaluates those checks on the open pull requests of each repository a tenant names in `advisory_repositories` of `PUT /v1/llm-policy` on the api role, and stores one advisory verdict per check and head commit. The list is the only switch, and it is empty for every tenant until an admin sets it: a repository that is not on it mints no token, reads nothing and sends nothing. These checks send source code to a model as diff hunks. List only repositories whose code may go to your configured gateway routes.

When a pull request is opened, updated, reopened or marked ready, the service reads the pull request with a token limited to `checks:write`, `contents:read`, `metadata:read` and `pull_requests:read` for that repository (using permissions the App already holds). It sends nothing when the pull request is a draft, when its head moved past the delivery, when its branch is in a fork, when it targets a branch other than the default branch (the base commit holds the check prompt, so the author must not choose it), when its author is a bot or cannot write to the repository, or when it changes more than 500 files, a rename counting as one. Then, for each decision in force for the changed files in any environment, it takes the `llm-advisory` checks whose `target` is absent or `diff`, at most 10 per head commit, and leaves out a sensitive decision. Each check sends the decision's title and statement, the prompt file its `ref` names read at the base commit, and the hunks of the files in its scope, with secrets and email addresses redacted.

A check is skipped, and the log counts it, when a file in its scope is an env file, a key or certificate, an SSH key or `CODEOWNERS`, or has a path that redaction would change, when GitHub left out the diff of a changed file, when a hunk does not match its own counts, when it holds more than 20 hunks or more than 12 KiB, or when its prompt file is missing, longer than 2000 characters, or one of the files a check never sends, which is then not read. The model answers `complies`, `deviates` or `unclear`, the hunks it rests on, and one plain sentence. Any other answer stores nothing. The server builds the places from its own hunks, the result is always `advisory` and the mode always `advise`, whatever mode the check declares, so nothing here blocks a merge. A redelivery and a push that sends the same hunks again call no model.

When at least one advisory verdict exists for the head commit, the service publishes a completed GitHub check run named `ipso / advisory` with conclusion `neutral`. The check-run title and summary are 100% server-authored (assessment counts and an advisory disclaimer, with no model text in Markdown). Every cited place becomes a plain-text line annotation (`warning` for `deviates`, `notice` for `complies` and `unclear`) carrying the scrubbed reason and an `AI-generated (<model_id>, prompt <prompt_version>)` label. No check run is created for skipped pull requests or heads with zero verdicts, and a publish failure returns an error so a webhook redelivery retries publishing from stored verdicts without calling the model again.

The job runs on one worker of its own, apart from the check runs and the merged pull requests, and is bounded to 15 minutes. When its queue of 64 is full, the job is dropped and logged and the check run of the delivery still runs. It spends the tenant's one monthly budget, which proposals and their relation hints share. The log of a finished job holds counts and the repository id only.

### Check the sandbox install

1. Install the App on one repository of a sandbox organization, and bind the installation to a tenant as above.
2. Open a pull request that adds an invalid file under `docs/decisions/`, such as one holding only `not a record`.
3. The pull request shows the failed check `ipso / decisions` with an annotation on that file.
4. Fix the file and push. The check passes.
5. Add any permission to the App and restart the service. It refuses to start.

### What happens on an event

| Event | Work |
| --- | --- |
| `pull_request` opened, synchronize, reopened | One check run on the head commit, over the files of the pull request. With `IPSO_GATEWAY_CONFIG` set and the repository opted in, the llm-advisory checks of the head commit too |
| `pull_request` ready_for_review, with `IPSO_GATEWAY_CONFIG` set and the repository opted in | The llm-advisory checks of the head commit |
| `push` to the default branch | One check run on the new commit, over the files since the previous commit |
| `pull_request` closed and merged, with `IPSO_GATEWAY_CONFIG` set and decision extraction turned on by the tenant | The discussion is read and turned into pending proposals for the tenant of the installation |
| `installation` deleted | The service asks GitHub, as the App, whether the installation is gone, and if it is, removes its binding before it answers |
| Anything else | Answered with 202, no work |

A delivery that would start work is answered 403 when its installation has no tenant, and 503 when the database cannot be asked, so GitHub records a failed delivery that can be redelivered. Neither is remembered, so the redelivery after a bind is worked.

GitHub sends `installation` events to every App, and an App cannot subscribe to them, so registering the App needs no setting for them. An uninstall is answered 202 when the binding is removed and when the installation had none. It is answered 503, and nothing is removed, when GitHub or the database cannot answer, or when GitHub still has the installation, so a failed removal can be redelivered. A suspended installation keeps its binding.

A run that cannot finish concludes as a failure with fixed text, and the service log names the reason. A delivery that repeats within the last 4096 does no work, and a job that failed can be retried with a redelivery.

## Check the result

A pull request or a push on a bound installation gets a check run. Invalid decision files are annotated. Engine checks do not run here.

## Limits

An installation can belong to only one tenant. The App requires exactly the permissions listed above. It can propose decisions from merged pull requests only when a gateway is configured, and a person must approve each proposal.

## Next

Register the App, bind the installation, and run the service are under those headings.
