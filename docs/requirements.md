# Validation against the architecture review

Paths are under `crates/`. Suites in `aqs-cli/tests` drive the real binary against real PostgreSQL and S3 storage; "deployment test" is `scripts/deployment_test.py`, against the shipped containers.

## Definition of done

| Requirement | Test |
| --- | --- |
| Isolation holds with layers 1 and 2 off | `aqs-worker/tests/isolation.rs` `lower_layers_refuse_other_tenants_files` |
| A query that ignores interrupts stops within 5 s | `aqs-cli/tests/lifecycle.rs` `a_query_that_ignores_interrupts_is_killed`, for a cancel and for a timeout |
| A worker out of memory fails no other project's query | Deployment test, with a 512 MB kernel limit |
| Killing the server at any point leaves no query stuck | `aqs-cli/tests/faults.rs` `repeated_server_crashes_leave_nothing_open`: 8 kills at different moments, 48 queries |

## Findings of the review

| # | Finding | Fixed by | Test |
| --- | --- | --- | --- |
| 1 | Customer SQL in the API process | Worker processes; DuckDB linked in `aqs-worker` only | `scripts/check-boundary.sh` |
| 2 | Isolation by validation only | One project and grant set per worker, never bound again | `isolation.rs` `projects_never_meet` |
| 3 | Any S3 location accepted | Uploads into managed prefixes only | No API takes a location |
| 4 | No real memory limit per query | Kernel limit per worker, DuckDB at 60% of it | Deployment test |
| 5 | Streaming against resumable cursors | Stored segments and signed cursors | `lifecycle.rs` `large_results_page_exactly_once` |
| 6 | Datasets change under queries | Immutable versions with file lists | `datasets.rs` `a_running_query_keeps_its_version_and_deletes_wait` |
| 7 | S3 and isolation came late | Built first | Commit history, milestones |
| 8 | Incomplete state machine | Conditional updates, attempts, cancel time | `state.rs` and `postgres.rs` model tests |
| 9 | Tables missing | All ten schema changes | `aqs-store/tests/postgres.rs` |
| 10 | Unsafe cache key | No result cache in the MVP | n/a |
| 11 | JSON loses digits | Strings, with published types | `lifecycle.rs` `results_errors_and_types` |
| 12 | Metrics on the public API | Separate internal listener | `lifecycle.rs` `results_errors_and_types` |
| 13 | No plan for engine upgrades | Pinned version, function review test, written steps | `aqs-worker/tests/functions.rs` |

## MVP scope

| Requirement | Status | Test |
| --- | --- | --- |
| API keys: 256 bits, digest and prefix, two live secrets | Done | `isolation.rs` `roles_and_grants`; `secrets.rs` |
| Roles and dataset grants to a role or a key | Done | `roles_and_grants` |
| Keys with an end; organization keys replaced by the operator | Done | `audit_findings.rs` `aud_11…`, `aud_12…` |
| Row-level security as a backstop | Done | `row_level_security_hides_other_projects_even_without_a_filter` |
| Monthly partitions | Done | `aqs-store/tests/postgres.rs` |
| Append-only audit with outcome, address, request ID | Done | `audit_and_usage_are_append_only_and_versions_are_frozen` |
| SQL text encrypted, purged, fingerprint kept | Done | `sql_is_bound_to_its_query` |
| Uploads, versions, layout warnings | Done | `versions_csv_and_bad_files`, `layout_is_judged` |
| Replaced versions: restore, then delete their files | Done | `replaced_versions_can_be_restored_until_their_files_go`, `clean_up_races_with_commits_and_restores` |
| CSV converted to Parquet, in a sandbox | Done | `versions_csv_and_bad_files` |
| Damaged files harm nobody | Done | `damaged_parquet_never_hurts_the_service` |
| Running and queue limits, weights, `429` with `Retry-After` | Done | `queue_limit_rate_limit_and_noisy_neighbour`; `fair.rs` |
| Deadlines include queue time | Done | `cancel_and_timeout` |
| `wait_ms`, bound parameters, idempotency | Done | `results_errors_and_types`, `idempotency` |
| JSON and Arrow results, 24-hour life | Done | `large_results_page_exactly_once`, `results_expire` |
| Restart recovery | Done | `server_crash_fails_running_and_resumes_queued`, `graceful_restart_loses_nothing` |
| A lost answer to a commit changes no outcome | Done | `aqs-store/tests/postgres.rs` |
| A hostile worker harms only its own query | Done | `aqs-cli/tests/hostile_worker.rs` |
| Failures leave no objects behind; retention keeps pace | Done | `failed_and_interrupted_uploads_leave_nothing_behind`, `retention_keeps_pace` |
| Audit survives a client that disconnects | Done | `disconnecting_does_not_avoid_the_audit_log` |
| Worker, database and storage failures | Done | `aqs-cli/tests/faults.rs` |
| Hardened containers, network rules, no Docker socket | Done | Deployment test; `security/tests/red_team.py` |
| HTTPS with limits per address | Done | `scripts/https_test.py` |
| Known vulnerabilities in images | Done | `scripts/scan_images.sh`, nightly in CI |
| Metrics, structured logs, basic alerts | Done | `deploy/alerts.yml`, checked and tested with `promtool` |
| Daily backup, restore tested once | Done | Deployment test; you schedule `deploy/backup.sh` |
| OpenAPI and examples | Done | `aqs-server/tests/openapi.rs`, README |
| Load test and baseline | Done | [Baseline](operations.md#measured-baseline) |

Left out, as the review says: result cache, JSON as a source format, exports, external connectors, Arrow Flight SQL, and everything in its production column. A web interface is out of scope.

## Known limitations

- **For internal services only, for now.** That is the current scope; the isolation between projects stays as the review asks.
- **Not for open sign-up.** A kernel exploit could leave the container. The review requires gVisor or microVMs and a penetration test first. The same holds if an internal service lets its own users write SQL and they are strangers.
- **One server.** Upgrades and host failures mean downtime. A second server on the same database refuses to start.
- **HTTPS is not yet run against Let's Encrypt itself,** only against its test server. That needs a public domain.
- **Not yet run against AWS S3 itself.** The AWS setup is tested against RustFS under the AWS host name, with TLS. `scripts/aws_test.py` runs the same test with an AWS account.
- **No soak test longer than 6 hours.** A very slow leak would not show in the [measured run](operations.md#soak-test). Random SQL, damaged files and damaged messages are tested in CI, nightly with a new seed.
- **Appending trusts files that were checked before.** If one is damaged or deleted in the store later, queries notice, not the next commit.
- **`UHUGEINT` and `TIMETZ` results are refused** unless cast to `VARCHAR`, because Arrow cannot hold them exactly.
- **The compute quota can be passed by the work that is running** when it is used up. It is checked before a query or commit starts, and counted when it ends.
- **Signed URLs last 2 hours.** A revoked grant stops new queries at once, but a query that is already running finishes.
- **ARM64 images are prepared but not tested.**
