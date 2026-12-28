# Operations

## Settings

The server reads a TOML file (`--config` or `AQS_CONFIG`), then environment variables. `AQS_RESULTS__TTL_SECS=3600` sets `results.ttl_secs`. Unknown names are refused at start.

| Variable | Default | Meaning |
| --- | --- | --- |
| `AQS_DATABASE__URL` | required | The service role. The server refuses a role that bypasses row-level security, such as a superuser |
| `AQS_STORAGE__BUCKET`, `__REGION`, `__ENDPOINT` | bucket required | Leave the endpoint empty for AWS |
| `AQS_STORAGE__ACCESS_KEY_ID`, `__SECRET_ACCESS_KEY` | instance role | Needs get, put, delete and list on the bucket |
| `AQS_STORAGE__WORKER_ENDPOINT` | same endpoint | If workers reach the store under another name |
| `AQS_SECRETS__MASTER_KEY` | required | 64 hex digits |
| `AQS_LISTEN` | `0.0.0.0:8080` | The API. Put a TLS proxy in front |
| `AQS_INTERNAL_LISTEN` | `127.0.0.1:9090` | `/metrics`, `/readyz`. Never expose it |
| `AQS_TRUST_FORWARDED_FOR` | `false` | Set to `true` only behind your own proxy, so that the audit log has client addresses |
| `AQS_RESULTS__TTL_SECS` | 86400 | Life of results |
| `AQS_RETENTION__SQL_TEXT_SECS` | 2592000 | Life of encrypted SQL text |
| `AQS_UPLOADS__MAX_FILE_BYTES` | 10 GB | Per file |
| `AQS_EXECUTION__WARM_SECS` | 180 | How long an idle worker stays with its project |
| `AQS_LOG` | `info` | Log filter; logs are JSON |

Workers read `AQS_WORKER__MEMORY_MB`, `__THREADS`, `__SPILL_MB`, `__SPILL_DIR`, `__SOCKET`, `__HTTP_PROXY` and `__REQUIRE_SANDBOX`. **`MEMORY_MB` must equal the container's memory limit;** DuckDB gets 60% of it. All others are in `crates/aqs-server/src/config.rs` and `crates/aqs-worker/src/config.rs`.

## Sizing

Reserve 2 CPUs and 8 GB for the server and the system. Divide the rest among workers: 1 to 4 GB per DuckDB thread. A 16 CPU, 64 GB host fits 7 workers with 2 CPUs and 8 GB each. **Do not start more workers than CPUs allow;** a queue is faster than overload. [Measured numbers](#measured-baseline) are below.

Spill space is on the Docker data disk, up to `SPILL_MB` per worker.

## Deployment notes

- Set `AQS_VERSION` in `.env` to a tag you build, not `local`, so that you can roll back.
- Put a TLS proxy (Caddy, nginx, a load balancer) in front of `AQS_BIND`.
- **Object stores outside the host:** workers sit on an internal network. Run an outbound proxy on that network that allows only the store's host name, and set `AQS_WORKER__HTTP_PROXY=proxy:3128`.
- Give PostgreSQL its own host or a managed service if you can. Run `aqs migrate --service-role aqs_app` as the owner role, then point `AQS_DATABASE__URL` at the service role.
- Add bucket lifecycle rules as a safety net: abort incomplete multipart uploads after 1 day, and expire `*/q/*` after a few days if the store can match it.

## Monitoring

Scrape the internal listener from inside the server's network and load [`deploy/alerts.yml`](../deploy/alerts.yml).

| Question | Metric |
| --- | --- |
| Is it up? | `aqs_database_up`, `aqs_workers{state}`, `/readyz` |
| Are customers waiting? | `aqs_queue_seconds`, `aqs_queue_depth`, `aqs_queue_rejections_total`, `aqs_worker_acquire_seconds` |
| Do queries fail? | `aqs_queries_total{state,code}`, `aqs_worker_exits_total{reason}` |
| Do they stop when told? | `aqs_interrupt_to_stop_seconds`, `aqs_worker_kills_total` |
| Is memory close to the limit? | `aqs_worker_peak_rss_bytes` next to `aqs_worker_engine_memory_bytes` |
| Is someone probing? | `aqs_policy_refusals_total`; then `query.policy` in the project's audit log |

Metrics carry no project or query IDs. Logs do: search for `request_id` or `query`.

## Backup and restore

```sh
deploy/backup.sh > aqs-$(date +%F).dump     # daily, copied off the host
deploy/restore.sh < aqs-2026-12-28.dump     # stops the server, replaces the metadata
```

- `scripts/deployment_test.py` runs both, on an empty volume. Still, restore a real backup once before the first customer.
- **Datasets live only in object storage.** Turn on bucket versioning or replication. Deleted datasets keep their files for 2 hours, so a restored database can point to files that are gone if it is older.
- **Without the master key,** stored SQL text is unreadable and queued queries cannot resume. Datasets, keys and results still work.

## Upgrades

1. Back up.
2. Build the new image, `docker compose up -d`. `migrate` runs first; the server refuses a schema it does not know.
3. Queued queries resume. Running ones get 15 seconds, then fail as `SERVER_RESTARTED`, which clients may retry.

Rolling back needs the previous image, and the backup if the schema changed. Server and workers must have the same version.

**DuckDB upgrades** need a review, at least once a year (2.0 support ends in October 2027). Change the version in `Cargo.toml` and the hashes in `Dockerfile` and `scripts/dev-deps.sh`. `functions.rs` then lists every new function; add each to the allowed or the denied file.

## Incidents

| Symptom | Do |
| --- | --- |
| `503` on every request | PostgreSQL is down. Running queries save their state when it is back within a minute |
| Queries fail with `STORAGE_UNAVAILABLE` | Check the store and `/readyz`. Clients can retry |
| `aqs_workers` is 0 | `docker compose logs worker`. "cannot connect" means the socket volume; "sandbox" means the kernel refuses seccomp or `no_new_privs` |
| One project fills its queue | Lower `max_running` or `weight` with `PUT /v1/projects/{id}/limits`. It works at once |
| A leaked API key | `DELETE /v1/keys/{id}` works at once. Read `/v1/audit-logs` for its use |
| A leaked master key | Set a new one and restart. Open cursors and stored SQL text become unreadable |
| Many `QUERY_OUT_OF_MEMORY` | Give workers more memory and run fewer of them |
| A suspected escape from a worker | `docker compose stop worker`, keep the containers, revoke the project's keys. The worker held signed URLs for that project's granted files only |

One host means planned downtime and no failover. Say so in the service agreement.

## Measured baseline

`scripts/load_test.py` against the Compose deployment on one 4-core, 15 GB machine: 4 workers with 1 CPU and 2 GB each, 2 projects, 500,000 rows per project, a mix of point lookups, aggregations and top-100 sorts. The load generator ran on the same machine. No query failed.

| Clients | Queries/s | p50 ms | p95 ms | p99 ms |
| --- | --- | --- | --- | --- |
| 2 | 70.7 | 28 | 37 | 40 |
| 4 | 102.6 | 39 | 52 | 58 |
| 8 | 109.1 | 72 | 92 | 102 |
| 16 | 106.4 | 150 | 175 | 186 |

Past one client per worker, more clients only wait longer. The data is small and warm, so this shows overhead and queueing, not scan speed. Measure with your own data before you promise numbers.
