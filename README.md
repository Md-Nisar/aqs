# AQS: managed analytical query service

Application services upload Parquet or CSV files, then run SQL over them through an HTTP API. DuckDB does the analytics. AQS adds what DuckDB leaves out: tenants, API keys, isolation, scheduling, stored results, limits and audit.

**Scope for now: our own internal services only.** Customers get no keys and no access to the API. See [what this means for setup](docs/operations.md#use-by-internal-services) and [what has to change first](docs/requirements.md#known-limitations) if that changes.

It implements the MVP of the *Managed Analytical Query Service: architecture review* (December 2026). [docs/requirements.md](docs/requirements.md) maps each requirement to its code and test.

```text
 clients ── HTTPS ──▶ aqs server (trusted)                aqs worker × N (sandboxed)
                      API, keys, grants, limits   socket   guard ─ kills and replaces ─▶ engine
                      fair queue, deadlines     ◀───────▶  one DuckDB, one project, one query
                      result segments, cursors             locked settings, exact file list
                         │              │                        │ read-only signed URLs
                     PostgreSQL     object storage ◀─────────────┘
```

**The server never parses or runs the SQL it receives.** Workers have no secrets, no write access to storage, and no route to PostgreSQL or the internet.

## Quick start

You need Docker with Compose. The first build compiles DuckDB from source and takes a while.

```sh
deploy/make-env.sh                 # writes .env with fresh random secrets; keep a copy
docker compose up -d --build --wait
docker compose exec server /usr/local/bin/aqs bootstrap --organization acme   # prints the organization key once
```

Objects go into a bundled store. To use AWS S3 instead, see [docs/operations.md](docs/operations.md#aws-s3) before the first start.

The API is reachable from this host only. To offer it to services on other hosts, [turn on HTTPS](docs/operations.md#https).

```sh
export AQS=http://127.0.0.1:8080 ORG_KEY=aqs_...

# A project with its first admin key
curl -s $AQS/v1/projects -H "Authorization: Bearer $ORG_KEY" -H 'Content-Type: application/json' -d '{"name": "demo"}'
export KEY=aqs_...                 # admin_key from the reply
auth="Authorization: Bearer $KEY"; json="Content-Type: application/json"

# A dataset: create, upload, commit
curl -s $AQS/v1/datasets -H "$auth" -H "$json" -d '{"name": "sales"}'
printf 'region,amount\nnorth,10.5\nsouth,7\nnorth,1\n' |
  curl -s -X PUT $AQS/v1/datasets/sales/files/q1.csv -H "$auth" --data-binary @-
curl -s $AQS/v1/datasets/sales/versions -H "$auth" -H "$json" -d '{"wait_ms": 30000}'

# A query, with the result in the same reply
curl -s $AQS/v1/queries -H "$auth" -H "$json" \
  -d '{"sql": "SELECT region, sum(amount) AS total FROM sales WHERE amount > ? GROUP BY region ORDER BY region", "params": [0], "wait_ms": 10000}'
```

## API in brief

The full contract is at `/v1/openapi.json` and in [docs/openapi.json](docs/openapi.json).

| Task | Request |
| --- | --- |
| Run SQL | `POST /v1/queries` with `sql`, `params`, `timeout_ms`, `wait_ms`; optional `Idempotency-Key` header |
| Follow, list | `GET /v1/queries/{id}`, `GET /v1/queries` |
| Read results | `GET /v1/queries/{id}/results?cursor=&limit=`; add `Accept: application/vnd.apache.arrow.stream` for Arrow |
| Cancel, delete | `POST /v1/queries/{id}/cancel`, `DELETE /v1/queries/{id}` |
| Load data | `POST /v1/datasets`, `PUT /v1/datasets/{name}/files/{file}`, `POST /v1/datasets/{name}/versions` |
| Undo a commit | `POST /v1/datasets/{name}/versions/{version}/restore`, for 7 days after the version was replaced |
| Share data | `PUT /v1/datasets/{name}/grants` with `role` or `api_key_id`, and `permission` |
| Run a project | `/v1/keys`, `/v1/usage`, `/v1/audit-logs` (role `admin`); `/v1/limits`, `/v1/quotas` (every role) |
| Run an organization | `/v1/projects`, `/v1/projects/{id}/limits`, `/v1/projects/{id}/quotas` (role `org_admin`) |

- **A failed query is not an HTTP error.** The reply is `200` with `state` and `error.code`. HTTP errors are about the request itself.
- **`BIGINT`, `UBIGINT`, `HUGEINT` and `DECIMAL` are strings in JSON,** because many clients lose digits. `columns` has the types.
- **Errors say whether to retry:** `retryable`, plus a `Retry-After` header where waiting helps.
- **One row may have at most 16 MB, and about 8 MB as JSON.** A larger row fails the query with `RESULT_TOO_LARGE`; one too large only for JSON can still be read as Arrow.
- **Cast `UHUGEINT` and `TIMETZ` results to `VARCHAR`.** They have no exact form in Arrow, so they are refused.
- **Repeat a request after `429` and `503`,** but not at once. Wait for the seconds in `Retry-After`. If the next try fails too, double the wait each time, up to a minute, and add a random part so that your clients do not all come back together. Give up after a few tries. To repeat `POST /v1/queries` safely, send an `Idempotency-Key`.
- **`GET /v1/limits` shows the limits of a project.** All its keys share `requests_per_second`. It can have 8 uploads and 8 large result reads open at once.
- **Lists come in pages** of at most 1,000 entries: pass `next` as `before` for queries, versions and the audit log, and as `after` for the others.
- **Names and types of the columns of a result** may have 1 MB together.
- **Give keys an end** with `expires_in_secs`, above all those for people and CI. Such a key cannot make or rotate one that works for longer, so its successor comes from an admin key without an end.
- **SQL is one `SELECT`** over datasets by name. Files, settings, extensions and system tables are refused.

| Role | Can |
| --- | --- |
| `org_admin` | Create projects, set their limits. No access to data |
| `admin` | Everything in one project |
| `writer` | Create datasets; use its own and granted ones |
| `reader` | Query granted datasets |

## Development

Linux x86-64, Rust 1.100, Docker.

```sh
scripts/dev-deps.sh     # official libduckdb and httpfs into .dev/, checked by hash
scripts/test.sh         # starts PostgreSQL and object storage, runs every test
scripts/coverage.sh     # the same tests, with a coverage report
. .dev/env              # for cargo in your shell; add --no-default-features to skip compiling DuckDB
```

| Suite | Where |
| --- | --- |
| Isolation with grants and SQL policy off | `crates/aqs-worker/tests/isolation.rs` |
| Every engine function is reviewed | `crates/aqs-worker/tests/functions.rs` |
| Isolation, lifecycle, datasets, faults through the real binary | `crates/aqs-cli/tests/` |
| Row-level security, state races | `crates/aqs-store/tests/postgres.rs`, `crates/aqs-core/src/state.rs` |
| The server against a hostile worker | `crates/aqs-cli/tests/hostile_worker.rs` |
| Memory limits, networks, privileges, backup in containers | `scripts/deployment_test.py` |
| HTTPS, certificates, limits per address | `scripts/https_test.py` |
| Known vulnerabilities in all images; nightly | `scripts/scan_images.sh` |
| Random SQL, damaged files and messages; nightly with a new seed | `scripts/fuzz.sh` |
| Hours of mixed load, with or without injected failures | `scripts/soak_test.py` |
| Load | `scripts/load_test.py` |

After changing SQL in `aqs-store`: `cargo sqlx prepare` in that crate, with `DATABASE_URL` set to a database that has all its migrations. After changing the API: `cargo run -p aqs-cli -- openapi > docs/openapi.json`.

## More

- [Architecture and decisions](docs/architecture.md): how it works, what was reused and why, assumptions
- [Operations](docs/operations.md): settings, sizing, monitoring, backup, upgrades, incidents
- [Test on AWS S3](dev/aws-s3-test.md) from your machine
- [Requirements](docs/requirements.md): validation against the review, and known limitations
- [Backlog](docs/BACKLOG.md), also as [GitHub issues](https://github.com/md-nisar/aqs/issues)
