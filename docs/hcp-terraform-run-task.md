# HCP Terraform run task

## Context

Tom, a backend developer in an online shop, needs a storage bucket for product photos today. Tom changes the Terraform and starts a run in HCP Terraform straight away, to see if it works. Kate, the platform engineer, added `ipso check plan` to the CI of that repository a month ago.

## Problem

The run starts in HCP Terraform, so the check in CI never sees its plan. The bucket is public, which the shop decided against. The plan is green, Tom confirms it, and the bucket is on the internet before a pull request exists.

## Before you start

The service has no database and no tenant data, and one service holds one bundle. Compile and sign the bundle in a job you trust, with the ipso CLI.

## Solution

`ipso-server runtasks` is a run task for HCP Terraform and Terraform Enterprise. It reads the plan of a run, evaluates it against a signed policy bundle with the rules of `ipso check plan`, and reports the result to the run. Every run of an attached workspace passes through it, whoever starts the run.

![Run task sequence from bundle verification to the result callback and HCP enforcement](diagrams/hcp-run-task.svg)

At startup, the service verifies the bundle's digest and signature. For each run, it fetches the JSON plan, evaluates it in memory against that bundle and reports `passed` or `failed` to HCP Terraform. A failed mandatory task stops the apply. A failed advisory task shows a warning and lets the apply continue. A run cannot change the rules it is checked against, because they come only from the signed bundle.

### 1. Kate: put the decisions in a signed bundle

Kate [compiles and signs](#build-the-bundle) the shop's decisions in a CI job, and [starts the service](#run-the-service) with that bundle, its digest and the public key.

### 2. Kate: attach the task

Kate [creates the run task](#create-the-run-task) in HCP Terraform and attaches it to the workspace at the post-plan stage, with **Mandatory** enforcement.

### 3. Tom: start the run again

The plan is the same. This time the task reports `failed`, and its outcome names the check and the address of the bucket. HCP Terraform doesn't offer the apply. The outcome holds no violation message, so Tom runs `ipso check plan` on the plan to read why.

### 4. Tom: make the bucket private

Tom changes the bucket and starts another run. The task reports `passed`, and HCP Terraform offers the apply.

### Build the bundle

Compile and sign your decisions in a job you trust, with the [`ipso` CLI](https://github.com/ipsofacto-io/ipso):

```sh
ipso compile
ipso bundle pack --layout bundle
ipso bundle sign --layout bundle --key private.pem
```

`pack` prints the digest. Give the service the layout, that digest, and the public key. The service verifies them at start and refuses to run on an unsigned layout, another digest, or a bad signature. Restart it to move to a new bundle.

### Run the service

```sh
IPSO_RUNTASK_HMAC_KEY=<key> \
IPSO_RUNTASK_BUNDLE=/etc/ipso/bundle \
IPSO_RUNTASK_BUNDLE_DIGEST=sha256:<digest> \
IPSO_RUNTASK_BUNDLE_PUBLIC_KEY=/etc/ipso/bundle.pub \
ipso-server runtasks
```

| Variable | Meaning |
| --- | --- |
| `IPSO_RUNTASK_HMAC_KEY` | The HMAC key of the run task, at least 32 bytes |
| `IPSO_RUNTASK_BUNDLE` | The signed OCI layout |
| `IPSO_RUNTASK_BUNDLE_DIGEST` | The pinned manifest digest, `sha256:<hex>` |
| `IPSO_RUNTASK_BUNDLE_PUBLIC_KEY` | The public key that verifies the bundle |
| `IPSO_RUNTASK_ENV` | Optional. Limits the checks to one environment, as `--env` does |
| `IPSO_RUNTASK_HOST` | Optional. The API host, `app.terraform.io` by default. Set it for Terraform Enterprise or another HCP region |
| `IPSO_RUNTASK_PLAN_HOSTS` | Optional. Comma-separated hosts a plan download may redirect to, `archivist.terraform.io` by default. Set it with `IPSO_RUNTASK_HOST` |
| `IPSO_LISTEN_ADDR` | Listen address, `:8080` by default |

For a customer who keeps plans inside their own network, the enterprise binary splits this service in two: a gateway in the control plane that checks the signature and queues the task, and an agent in the customer cluster that downloads the plan, evaluates it with its own bundle, and reports to the run. The package `runtask` holds both halves. The control plane never reads the plan.

The listener speaks plain HTTP, so put TLS and a rate limit in front of it. HCP Terraform has to reach the host over HTTPS. `GET /healthz` answers 204. It says nothing about HCP Terraform.

### Create the run task

In the organization's **Settings > Run tasks**, create a task:

| Setting | Value |
| --- | --- |
| Endpoint URL | `https://<host>/runtasks/hcp-terraform` |
| HMAC key | The value of `IPSO_RUNTASK_HMAC_KEY` |

When you save, HCP Terraform sends a signed request that belongs to no run. The service answers it 200 and does nothing else, and the save succeeds. Then attach the task to a workspace:

| Setting | Value |
| --- | --- |
| Run stage | Post-plan, or pre-apply |
| Enforcement level | **Mandatory** |

The enforcement level decides whether the run stops. With **Advisory**, HCP Terraform shows a failed result as a warning and lets the apply go on. On any other stage the service reports a failure that asks you to move the task.

### What the run shows

| Result | Run task status | What the run does |
| --- | --- | --- |
| A block-mode check has a violation that nothing covers | `failed` | A mandatory task stops the apply |
| A check fails to evaluate, or the plan cannot be read | `failed` | The same. The service fails closed |
| A warn-mode or advise-mode check has a violation | `passed` | The apply can go on, and the outcome shows the warning |
| A waiver or a baseline covers a violation | `passed` | The apply can go on, and the outcome shows `Waived` |
| No check applies | `passed` | The message says `no checks selected` |

An outcome names the check and lists up to 50 resource addresses. It carries no violation message, because a message can quote an attribute. Sensitive values stay out of the plan output readers of the run can see, and the JSON plan this service reads holds them in the clear. To read the messages, run `ipso check plan` on the plan where you are allowed to see it.

If the service cannot reach the callback, it tries three times. After that it reports nothing, and HCP Terraform times the task out after 10 minutes. A mandatory task then stops the apply.

### What the service holds

- The access token of a run stays in memory for that job. It goes only to `IPSO_RUNTASK_HOST`, and a redirect is never followed with it.
- The plan stays in memory for that job, and it is never written to disk or logged. The log holds the plan hash, the number of checks, and the number that failed. A plan is at most 256 MiB, and four jobs run at a time, so size the memory for that.
- The HMAC key and the access token are not logged. Neither are plan URLs, because a download URL is a credential.
- A request without a valid signature is answered 401 before anything reads it.

### Validation on HCP Terraform

The tests run against a fake API that follows the published contract. On 2026-11-02 the service also ran against HCP Terraform, with Terraform 1.16.4, a mandatory post-plan task, a public HTTPS tunnel in front of the listener, and the decisions of the [`ipsofacto-io/examples` Atlantis sample](https://github.com/ipsofacto-io/examples/tree/main/atlantis/sample) in a signed bundle:

| Case | What HCP Terraform did |
| --- | --- |
| A plan that breaks a blocking decision | The task reported `failed` with "1 blocking, 0 could not be evaluated, 1 warnings, 0 waived, 0 passed". The run ended with `Task Stage failed`, and no apply was offered |
| A plan that breaks only a warning decision | The task reported `passed` with "0 blocking, 0 could not be evaluated, 1 warnings, 0 waived, 1 passed", and the apply was offered |
| A request with a wrong `X-TFC-Task-Signature` | The service answered 401 |
| Saving the task | HCP Terraform sent a signed request that belongs to no run, and the save succeeded on the 200. The service then also reported a result for it, which HCP Terraform refused with 401. A request outside the four run stages now does no work |

The service logged the plan hash and the check counts of each run, and nothing from the plan.

To validate your own deployment:

1. Run it on a public host and create the task. The save succeeds once the service answers HCP Terraform's request with 200.
2. Attach it to a workspace at post-plan with mandatory enforcement.
3. Start a run with a plan that breaks a blocking decision. The task should show `failed`, the outcome should list the resource, and the apply should not be available.
4. Start a run that breaks only a warning decision. The task should show `passed`, the outcome should show the warning, and the apply should be available.
5. Send a request with a wrong `X-TFC-Task-Signature`. The answer should be 401.

## Check the result

The service verifies the layout, the digest, and the signature at start, and it refuses to run on an unsigned layout, another digest, or a bad signature. A blocking decision is reported on the run.

## Limits

Restart the service to move to a new bundle. The service does not hold tenant data. What the service holds is under What the service holds.

## Next

Build the bundle, run the service, and create the run task are under those headings.
