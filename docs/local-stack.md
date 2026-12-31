# Run the control plane on a laptop

## Context

Emma, a payments developer in an online shop, wants to write a small script that lists the decisions of a repository in the team's release notes. The script needs the control plane API. Kate, the platform engineer, hasn't installed it yet and asks if it's worth a cluster.

## Problem

Emma can't answer without trying it. But the API needs a database, an https issuer, and a person before it answers one call. Setting those up by hand takes longer than writing the script.

## Before you start

You need Docker with Compose v2. Copy `.env.example` to `.env`. The values in `.env.example` are test-only. It is not a supported install: the Helm chart and the bundle are [install.md](install.md).

## Solution

One Compose file starts the control plane with everything it needs: PostgreSQL 18, the migrations, a seeded tenant, Dex as the OIDC provider, and the worker that runs its jobs. It is for trying the API and for developing against it. It is not a supported install: the Helm chart and the bundle are [docs/install.md](install.md).

### 1. Emma: start the stack

Emma copies the test values and starts everything with [two commands](#start-the-stack). The first start builds the server image, so it takes a few minutes.

### 2. Emma: make the first call

Emma asks Dex for a token as under [Call the API](#call-the-api) and lists the scopes. The registry is new, so the list is empty:

```json
{"known":"2026-12-31T13:51:04.69465484Z","scopes":[]}
```

The same call without the token is refused with 401:

```json
{"error":"unauthorized"}
```

### 3. Emma: add something to read

The seeded person is an admin, who may create scopes. Emma creates one for the shop:

```sh
curl --silent -X POST http://127.0.0.1:8080/v1/scopes \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"kind":"org","selector":"shop"}'
```

```json
{"id":"01a2cc5e-7c8f-7ed5-be6a-b7216999f006","parent_id":null,"kind":"org","selector":"shop"}
```

Now Emma knows which token the API wants and what its answers look like, and can write the script. On a real install the address is another one, and the token comes from the company's identity provider. Emma [removes the stack](#clean-up) and tells Kate what the team would use.

### Start the stack

```sh
cp .env.example .env
docker compose up --build
```

The values in `.env.example` are test-only, and they are the only place a credential lives. Copy the file to `.env` to change one. Nothing is published except two loopback ports: the front on `127.0.0.1:8080` and Dex on `127.0.0.1:5556`.

### What starts

The [control-plane map](architecture.md) shows how the API, worker and database fit together. Compose starts these services:

- `postgres`: PostgreSQL 18, with the two roles of the install in the README: `ipso_migrate` owns the schema, and `ipso_app` owns nothing and cannot bypass row-level security.
- `certs`: makes a throwaway CA and a certificate for Dex, because the API only accepts an https issuer. The CA key is deleted after signing.
- `dex`: the OIDC provider, with the clients `ipso-api` and `other-app` and one test user.
- `migrate`: applies the migrations as the migration role, then exits. It is the only service that holds that credential.
- `seed`: runs `ipso-server tenant create` as the application role. It writes the tenant row, the wrapped data key of the tenant, one person, and the login that binds the test user's subject to that person, who becomes the tenant's `admin` ([docs/roles.md](roles.md)). It is the only service that reads the key encryption key `IPSO_TENANT_KEK`, and it is safe to run again. [docs/tenants.md](tenants.md) shows the other tenant commands.
- `api`: `ipso-server --role=api` as the application role, with browser sign-in through Dex. It refuses to start as a role that owns a table or can bypass row-level security, for a tenant with no row, and when it holds the migration credential.
- `worker`: `ipso-server --role=worker` as the application role. It serves no request and has no port. It refuses to start as a role that owns a table or can bypass row-level security, for a tenant with no row, when River's tables are missing, and when it holds the migration credential.
- `front`: nginx, the only way in. It allows each client address 20 requests a second with a burst of 40, before a request reaches the API, so a request with no valid token is limited too.

The worker runs the waiver notice sweep and the premise sweep when it starts and then every hour, as River jobs in the same database. The registry is empty here, so a sweep records nothing. To see the jobs it ran:

```sh
set -a; . ./.env; set +a
docker compose exec -e PGPASSWORD="$IPSO_APP_PASSWORD" postgres psql --host=127.0.0.1 --username=ipso_app --dbname=ipso \
  --command="SELECT id, kind, state, finalized_at FROM river.river_job ORDER BY id DESC LIMIT 5"
```

A premise is probed only on a host the tenant has allowed, and the allowlist is empty here, so a premise on a decision is recorded as an `error` until you add its host. The seeded admin allows a host with `POST /v1/premise-hosts` and reads the list back with `GET /v1/premise-hosts`, and a person finds the open review reasons with `GET /v1/premise-reasons`. Without a token, insert a row as the application role, with the tenant set for the transaction. A premise that was recorded as an error is probed again when its `every` days have passed:

```sh
set -a; . ./.env; set +a
docker compose exec -e PGPASSWORD="$IPSO_APP_PASSWORD" postgres psql --host=127.0.0.1 --username=ipso_app --dbname=ipso --single-transaction \
  --command="SELECT set_config('ipso.tenant', '$IPSO_TENANT_ID', true)" \
  --command="INSERT INTO registry.premise_host_allow (tenant_id, host, allowed) VALUES ('$IPSO_TENANT_ID', 'status.example.com', true)"
```

### Call the API

The API answers a token that Dex minted for the `ipso-api` client, and refuses every other. Ask Dex for one with the password grant. The CA is in the `certs` volume:

```sh
docker compose cp certs:/certs/ca.pem ./ca.pem
set -a; . ./.env; set +a
TOKEN=$(curl --silent --cacert ca.pem https://localhost:5556/dex/token \
  --data grant_type=password --data scope=openid \
  --data username="$IPSO_DEX_USER" --data-urlencode password="$IPSO_DEX_PASSWORD" \
  --data client_id=ipso-api --data-urlencode client_secret="$IPSO_API_CLIENT_SECRET" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
curl --silent -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/v1/scopes
```

### Sign in with a browser

The stack also signs a person in through Dex ([docs/login.md](login.md)), as the client `ipso-login`. Dex puts `https://dex:5556/dex` in every redirect, so the browser needs two things on the host:

```sh
echo "127.0.0.1 dex" | sudo tee -a /etc/hosts
docker compose cp certs:/certs/ca.pem ./ca.pem
```

Trust `ca.pem` in your browser or operating system for this session, or accept the warning for `https://dex:5556`. Then open exactly `http://localhost:8080/auth/login/dex`. `localhost` and `127.0.0.1` are different hosts to a cookie, and the sign-in origin is `http://localhost:8080`. Sign in as the test user (`IPSO_DEX_USER` and `IPSO_DEX_PASSWORD` of `.env`). The browser lands on `/`, which is the web app ([docs/web-app.md](web-app.md)), and the session cookie is set, so the app shows the registry. Open `http://localhost:8080/` without signing in to see its sign-in page, and `http://localhost:8080/v1/scopes` in the same browser to see the API answer with the cookie.

To sign out, run `fetch('/auth/logout', {method: 'POST'})` in the console of `http://localhost:8080`. The test user is the one the seed bound, so the sign-in works for it and for nobody else: a person Dex would let in and the seed never bound gets 403 `unknown_login`.

`GET /healthz` needs no token. The routes are in [api/openapi.yaml](../api/openapi.yaml). The registry is empty. The seeded person is an admin, who may create scopes and edit the premise allowlist, and the other writes need the roles of [docs/roles.md](roles.md). The web app approves drafts and records waivers and supersessions for a person who holds the role for them, so the seeded admin gets a 403 there ([web-app.md](web-app.md)).

A token minted for `other-app` is refused with 401, and a valid token whose subject the tenant never bound is refused with 403. The tenant is never read from the request: a `tenant` key in the query is 400.

### Clean up

```sh
docker compose down --volumes
```

This removes the database and the certificates. The next `up` makes new ones.

### How it is tested

`ci / compose` starts this stack from a clean checkout with `.env.example`, runs `deploy/compose/smoke_test.go` against it, checks that the worker completes its first sweep, and checks that `ipso-server --role=api` and `ipso-server --role=worker` exit with "refusing to start" when they are given the migration role. The images are pinned by digest, so a run never picks up a different build.

### Remote MCP

The stack does not mount the remote MCP handler. It needs an authorization server that offers PKCE with S256 and Client ID Metadata Documents, and Dex offers no Client ID Metadata Documents. A deployment with such a server sets `IPSO_MCP_ISSUER` and `IPSO_MCP_RESOURCE_URL` on the `api` service, and the handler is mounted with its own audience.

## Check the result

`docker compose up --build` serves the front on `127.0.0.1:8080` and Dex on `127.0.0.1:5556`. Nothing else is published.

## Limits

The values are test-only. This stack is not the supported install. Remote MCP on this stack is under Remote MCP, and it is still the laptop.

## Next

What starts, how to call the API, and how to sign in are under those headings. The seeded multi-role overlay is in [sandbox.md](sandbox.md).
