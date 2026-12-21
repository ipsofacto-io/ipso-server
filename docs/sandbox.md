# Try the control plane with seeded roles

## Context

The laptop stack in [local-stack.md](local-stack.md) seeds one admin and an empty registry. An admin cannot approve a proposal or record a waiver, so a first visit cannot show the review path.

## Problem

A person who wants to try sign-in, the registry, a pending proposal and a waiver needs three people with different roles, and data that is already there.

## Before you start

You need Docker with Compose v2, Python 3 and OpenSSL. Copy `.env.example` to `.env`. The values are test-only. This overlay is not a supported install.

## Solution

The overlay in `deploy/sandbox` starts the same services as the laptop stack, replaces the Dex users with three static accounts, and leaves a client container with `ipso` 0.7.0. `go run ./deploy/sandbox/renderdex` writes the password hash into a local file before Dex starts. It does not change `compose.yaml`.

```sh
cp .env.example .env
go run ./deploy/sandbox/renderdex
docker compose --env-file .env -f compose.yaml -f deploy/sandbox/compose.yaml up --build --detach
docker compose -f compose.yaml -f deploy/sandbox/compose.yaml cp certs:/certs/ca.pem ./ca.pem
bash deploy/sandbox/seed-sandbox.sh
```

The seed is safe to run again. It uses the public API, so roles, row-level security and the audit chain stay in force.

| Email | Password | Role |
| --- | --- | --- |
| `admin@sandbox.local` | `sandbox-dev-only` | `admin` |
| `owner@sandbox.local` | `sandbox-dev-only` | `decision-owner` |
| `auditor@sandbox.local` | `sandbox-dev-only` | `auditor` |

Open exactly `http://localhost:8080`. Sign in as each person. The registry already holds the org scope `sandbox`, the decision `keep-sandbox-buckets-private`, a pending proposal titled `Require TLS on sandbox ingress`, a waiver, and one live verdict for `sandbox/control-plane`.

An admin can invite people and write scopes. A decision-owner can approve the pending proposal and record a waiver. An auditor can read the audit log and cannot propose. The admin still gets 403 on approval.

Ask Dex for a token the same way as the laptop stack, with one of the emails above:

```sh
set -a; . ./.env; set +a
TOKEN=$(curl --silent --cacert ca.pem https://localhost:5556/dex/token \
  --data grant_type=password --data scope=openid \
  --data username=owner@sandbox.local --data-urlencode password=sandbox-dev-only \
  --data client_id=ipso-api --data-urlencode client_secret="$IPSO_API_CLIENT_SECRET" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
curl --silent -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/v1/decisions
```

The client container already has `ipso` on `PATH`:

```sh
docker compose -f compose.yaml -f deploy/sandbox/compose.yaml exec client ipso --version
```

`ipso login` still needs a browser on the host, because the sign-in origin is `http://localhost:8080`.

### Clean up

```sh
docker compose -f compose.yaml -f deploy/sandbox/compose.yaml down --volumes
```

## Limits

The passwords are throwaway values on loopback. GitHub Actions verdict uploads stay off, as on the laptop stack. The seed writes one live verdict with a throwaway agent pin. Premise checks and LLM checks stay out of this sandbox.

## Next

Roles are in [roles.md](roles.md). Browser sign-in is in [login.md](login.md). The laptop stack without this overlay is in [local-stack.md](local-stack.md).
