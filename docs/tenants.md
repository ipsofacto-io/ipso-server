# Onboard, export, restore and offboard a tenant

## When you need this

**Situation:** Kate, a platform engineer, runs one control plane for an online shop and for a partner agency, each in its own tenant. The agency ends its contract and asks for its data.

**Problem:** The agency wants a file it can read without ipso. After that, none of its rows may stay in the live database, and the shop's rows sit in the same tables.

**Solution:** One command exports a tenant. Another one deletes it and checks that nothing is left.

**Steps:**

1. Ask the agency for its public age key, so only the agency can open the file.
2. Make the [export](#export) and hand it over.
3. Stop the tenant's api and worker, and run [`tenant offboard`](#offboard).
4. Tell the agency [what the deletion covers](#what-the-deletion-covers). Backups expire later.

## The commands

`ipso-server tenant` runs the life of a tenant from onboarding to deletion. These are operator commands. Each prints a JSON report of counts and table names and never a row. An admin of a tenant can also export it through the API, without an operator: see [Export through the API](#export-through-the-api).

| Command | Credential | What it does |
| --- | --- | --- |
| `tenant create` | the application role, `IPSO_DATABASE_URL`, and the key encryption key `IPSO_TENANT_KEK` | adds the tenant, its wrapped data key, and optionally its first person and login |
| `tenant export` | the application role, `IPSO_DATABASE_URL` | writes every row of the tenant to an age file |
| `tenant restore` | the migration role, `IPSO_MIGRATE_DATABASE_URL` | reads such a file into a fresh tenant |
| `tenant offboard` | the migration role, `IPSO_MIGRATE_DATABASE_URL` | deletes the tenant, proves it, and records a tombstone |
| `tenant bind-installation` | the application role, `IPSO_DATABASE_URL`, and the GitHub App `IPSO_GITHUB_APP_ID` and `IPSO_GITHUB_APP_PRIVATE_KEY` | says that a GitHub App installation belongs to the tenant |

`create`, `export` and `bind-installation` refuse to start as a superuser or a role that can bypass row-level security, for a table owner, and when `IPSO_MIGRATE_DATABASE_URL` is set. `restore` and `offboard` refuse a superuser and a `BYPASSRLS` role, because the policies of the migration role would mean nothing to them.

## Onboard

```sh
export IPSO_DATABASE_URL=postgres://ipso_app:...@db.example/ipso
export IPSO_TENANT_KEK="$(cat /path/to/kek.b64)"
ipso-server tenant create --tenant 0190a0a0-0000-7000-8000-000000000001 --name acme \
  --person 0190a0a0-0000-7000-8000-0000000000a1 --person-name "Kate" \
  --issuer https://accounts.google.com --subject 110169484474386276334
```

- The tenant id is chosen by the operator, and a process serves it with `IPSO_TENANT_ID`. An id that was offboarded is refused for good.
- The person is optional, and the four `--person` flags are given together or not at all. A tenant that will receive a restore is created without one.
- The person becomes the tenant's first `admin`, over the whole tenant, so someone can bind the others ([docs/roles.md](roles.md)). Running it again binds the admin only while the tenant has no admin, so it adds the role to a tenant created before roles existed and a deliberate revoke is kept while another admin remains.
- Running it again with the same arguments changes nothing. Different arguments are refused. A tenant that already has a wrapped key must open it with the key encryption key in use, so a wrong key stops here.
- The key encryption key is the base64 of 32 random bytes: `openssl rand -base64 32`. It never reaches the database, only `create` reads it, and the api and the worker never see it. Keep it in the secret store of the deployment, apart from the database and its backups. One key wraps the data keys of all tenants in the deployment.

## Bind a GitHub App installation

```sh
ipso-server tenant bind-installation --tenant <id> --installation 12345678 --account acme
```

The GitHub App service takes the tenant of a delivery from this binding and never from the payload, so an installation must be bound before the App does anything for it. The command asks GitHub, as the App, which account the installation is on, and binds nothing unless the installation is this App's and its account is the login given with `--account`. [github-app.md](github-app.md) shows where to find the installation id.

- An installation belongs to one tenant. A second tenant's bind is refused, and the error does not name the owner. Binding the same pair again changes nothing, and a tenant may hold several installations.
- The tenant must exist and must not have been offboarded.
- The application role can write a binding once and cannot change it. Offboarding removes a tenant's bindings, which frees the installation for another tenant. When an account uninstalls the App, `ipso-server webhooks` removes that installation's binding once GitHub confirms the installation is gone. A reinstalled App has a new installation id and needs a new bind.

## Export

```sh
ipso-server tenant export --tenant <id> --recipient age1pq1... --out acme.age
```

The file is encrypted to the hybrid (post-quantum) age public keys given with `--recipient`. `age-keygen -pq -o key.txt`, from age 1.3 or later, makes a pair and prints the public key, which starts with `age1pq1`. A native `age1` key, X25519 alone, is refused, because an archive is kept for years and should stay closed to a future quantum computer. Archives made earlier for a native key still open and still restore. It is created with mode 0600, never replaces a file, and is removed when the export fails. The customer opens it with stock tools:

```sh
age --decrypt -i key.txt acme.age | gunzip | jq -c 'select(.table == "registry.scope")'
```

It is one consistent snapshot. The first line is the header with the tenant, the format `ipso-tenant-export/2` and a fingerprint of the schema. Then every row is a line `{"table": ..., "row": {...}}`. After the rows come the decisions as EDR Markdown files, one line `{"file": ..., "text": ...}` for each version of each decision, and the last line lists the row count and SHA-256 of each table and the count and SHA-256 of the file lines. It holds all of the tenant's rows including the history tables and their transaction time. It leaves out the wrapped data key, the sessions and the open invitations, which hold credential hashes and end on their own, the tombstone, and the installation bindings, which are unique across tenants. After a restore, bind the installation to the new tenant if it should receive the App's deliveries. Evidence objects are not part of it yet.

The decisions can be read without ipso. A file is named `edr/current/<decision id>/v<version>_valid-<time>_known-<time>.md` for a version in force and `edr/history/...` for a version that was replaced, and each one passes `ipso check`. A field that a stored decision lacks is filled with a default and the file says `inferred: true`. This writes them to the current directory:

```sh
age --decrypt -i key.txt acme.age | gunzip | jq -r 'select(.file | strings | startswith("edr/") and (contains("..") | not)) | [.file, (.text | @base64)] | @tsv' |
  while IFS=$(printf '\t') read -r name text; do mkdir -p "$(dirname "$name")"; printf "%s" "$text" | base64 -d > "$name"; done
```

A restore ignores the files and restores from the rows. Format 1 archives, made before the files were added, still restore.

An archive is as sensitive as the database. Anyone who holds a recipient's private key reads it, and anyone with a recipient's public key can write one, so restore only an archive you made or have reason to trust.

## Export through the API

An admin of the tenant who is a person can ask for the same export. The worker makes the archive, so `--role=worker` has to be running for the tenant. The admin gives one hybrid age public key, `age1pq1...`, and the archive is encrypted to it and to nobody else.

```sh
curl -sS -X POST "$IPSO/v1/exports" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{"recipient":"age1pq1..."}'
```

The answer is 202 with the export in the state `pending`. The worker finds the request within a minute, so read it until it is `ready`, and then download it:

```sh
curl -sS "$IPSO/v1/exports/$ID" -H "Authorization: Bearer $TOKEN"
curl -sS -o acme.age "$IPSO/v1/exports/$ID/archive" -H "Authorization: Bearer $TOKEN"
```

`GET /v1/exports/current` gives the export the tenant holds, in any state, or 404 when there is none, so an admin finds the export again after the 409 of a second request. The web app has the same flow at `/export` ([web-app.md](web-app.md)), so the export needs no `curl`.

The file is the one `tenant export` writes, so the `age --decrypt` command above opens it and `tenant restore` reads it. The API refuses a recipient that is not exactly one hybrid public key, a native `age1` key included, with 400, and never quotes it.

A tenant holds one current export. While one is pending or running a new request is 409. Ten minutes after the last export finished or failed a new request is accepted, and sooner it is 429 with a `Retry-After`. A new request replaces a finished one: the old id is a 404 at once, and its parts are kept for half an hour so that a download in flight can end. An export can be downloaded for 24 hours and is then deleted, with the same half hour of grace. A process sends two archives at once and answers a third with 429 and a `Retry-After`. A tenant whose archive would pass 1 GiB gets an export in the state `failed`: use the operator command for it. The worker's log says why any export failed, and the admin can ask again.

The archive waits in PostgreSQL, encrypted to the key the admin gave, so a copy of the database holds no export in the clear. Each request and each download is logged with the person's id in `identity.action_log`, which is the hash chain of [docs/audit-log.md](audit-log.md). A reverse proxy in front of the API must let a download run for as long as the client takes and must not spool it to disk: the Compose front sets `proxy_max_temp_file_size 0`.

## Restore

```sh
ipso-server tenant create --tenant <new id> --name acme-restored
ipso-server tenant restore --tenant <new id> --identity key.txt --in acme.age
```

The target must exist and hold no rows but its own tenant row and key, and the schema of the archive must be this database's. The identity file must not be readable by others. One transaction writes the rows with their ids and their transaction time, and it commits only when the archive matches its trailer and no foreign key is left without its row. Any failure writes nothing. Every row takes the target's tenant id, whatever the archive says.

Restore runs as the migration role with triggers and foreign-key triggers off for its own transaction. That needs one grant from the administrator who installed the database, once ([README](../README.md#database-schema)):

```sql
GRANT SET ON PARAMETER session_replication_role TO ipso_migrate;
```

## Offboard

1. Stop the api and the worker of the tenant, and remove its entries from the LLM gateway configuration.
2. Export the tenant if the customer asked for it, and give them the file.
3. Run it:

```sh
ipso-server tenant offboard --tenant <id> --confirm acme
```

`--confirm` must be the name of the tenant, so a pasted id alone deletes nothing. In one transaction the command deletes every row of the tenant from every table that has a `tenant_id`, the wrapped data key and the installation bindings included, and the River jobs that name the tenant. It counts again, writes the tombstone, and commits. Then, in a new transaction, it looks a second time and exits non-zero if any row is left. A repeat removes what appeared since, such as a job a worker inserted while it was still running.

The tombstone, `tenancy.offboarding`, holds the tenant id, the row and job counts, whether a key was destroyed, the head of the hash chain of the action log that was deleted with the tenant (`log_seq` and `log_hash`, empty when the log was empty), and the time. It is the record that the tenant was offboarded, and it outlives the tenant. Nothing deletes it. The head is the `operator.offboard` entry, which the command appends and then deletes with the log, so a copy kept from an export verifies on its own and ends one entry before that head ([docs/audit-log.md](audit-log.md#retention-and-offboarding)).

### What the deletion covers

The deletion commitment is 30 days for live data. A successful offboarding command removes the tenant's live rows. Backups and point-in-time recovery can retain those rows until they expire, up to 35 days. The deployment uses a shared key encryption key, so a backed-up copy of the tenant's wrapped data key can still be opened during that time.

Offboarding deletes the live copy of the data key. No tenant data is currently encrypted with that key, so deleting the key does not erase backup data.
