# Threat model

Written on 2026-12-31 for commit `97da2ad`; controls and states updated on 2027-01-01 after the fixes. Line numbers are those of the reviewed commit. Weaknesses have IDs like `SEC-01`; see [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md). Paths are under `crates/` unless they start with another folder.

**Scope since 2027-01-01:** only internal services use AQS, so a "tenant" below is one of them. An attacker then needs a stolen key, a compromised service, or a service that puts input from outside into its SQL. The ratings of the findings still assume hostile tenants.

## What is protected, and from whom

| Asset | Where it is |
| --- | --- |
| Customers' data files and stored results | Object store, below an unguessable prefix per project |
| Metadata, audit log, usage | PostgreSQL, with row-level security per project |
| Store credentials, master key, database password | Environment of the server only |
| API keys | With the client; the database holds a SHA-256 digest |
| Availability for every tenant | One server process, one worker pool |

| Attacker | Starts with | Wants |
| --- | --- | --- |
| Stranger | Network access to the API or the HTTPS proxy | To stop the service or guess a key |
| Tenant | A valid project key: may send any SQL, files and parameters | Data of other tenants, free compute, to stop the service |
| Organization admin | A key with `org_admin`: creates projects, sets their limits | More than its share |
| Compromised engine | Code execution inside DuckDB, through SQL or a damaged file | The server, the store, other tenants |
| Supply chain | A dependency, image, extension or CI action | Code in the build or in production |

The operator, the host and PostgreSQL's superuser are trusted.

## Trust boundaries

```mermaid
flowchart LR
    C["Client"] -->|"1: HTTPS, limits per address"| P["nginx (optional)"]
    P -->|"2: API key"| S["Server<br/>all secrets, never parses SQL"]
    S -->|"5: row-level security"| D[("PostgreSQL")]
    S --> O[("Object store")]
    S <-->|"3: Unix socket, bounded frames"| G["Guard"]
    G -->|"4: seccomp, Landlock"| E["Engine: DuckDB<br/>customer SQL, no secrets"]
    E -->|"signed read-only URLs"| W["Gateway<br/>reads in one bucket"]
    W --> O
```

| # | Boundary | What enforces it | Privilege after it |
| --- | --- | --- | --- |
| 1 | Internet to proxy | `deploy/https/nginx.conf.template:30-33,80-81` | None |
| 2 | Request to principal | `aqs-server/src/api/mod.rs:180` `authenticate`, `app.rs:176`; roles in `Caller::require`; grants in `aqs-store/src/datasets.rs` `authorize` | One project and role; the project never comes from the request |
| 3 | Worker to server | `aqs-protocol/src/lib.rs` (frame limits `:22-28`), `aqs-server/src/stream.rs` `Framing`, `plausible` | Result of the one query it runs |
| 4 | SQL to process | `aqs-worker/src/policy.rs`, `engine.rs:127-180`, `sandbox.rs` | Files of one project's binding, for up to 2 hours |
| 5 | Query to row | `aqs-store/src/db.rs:146` `begin`; `migrations/0001_schema.sql:282-293`, `0006_quotas.sql:13-15` | Rows of one project |

## Entry points and untrusted input

| Entry | Input | First code that reads it |
| --- | --- | --- |
| Every request, also without a key | Method, path, headers | `api/mod.rs:220` `observe`, `:180` `authenticate` |
| `/healthz`, `/v1/openapi.json` | None used | `api/mod.rs` `router` |
| `POST /v1/queries` | SQL up to 2 MB, up to 1,000 parameters, times, idempotency key | `api/queries.rs:227` `submit` |
| `GET /v1/queries…`, results | Cursor, limit, `Accept` | `api/queries.rs:379,464`; `secrets.rs:115` `open_cursor` |
| `PUT /v1/datasets/{name}/files/{file}` | Up to 10 GB of Parquet or CSV | `api/datasets.rs:219` `upload`; parsed only in the engine |
| Datasets, versions, grants | Names, modes, IDs | `api/datasets.rs` |
| Keys, usage, audit, projects, limits | IDs, paging, limits | `api/admin.rs` |
| Internal listener, port 9090 | `/metrics`, probes; no login | `api/mod.rs:374`; bound to 127.0.0.1 by default (`config.rs:112`) |
| Worker socket | Hello, control messages, Arrow bytes | `pool.rs:133` `listen`, `stream.rs` |
| Command line and environment | Trusted operator | `aqs-cli/src/main.rs`, `config.rs` |

## Threat classes

"Holds" means that code and tests were checked and nothing was found, not that it is proven.

### 1. Engine and query escapes

DuckDB says that running untrusted SQL is unsafe by design, and that its settings are no substitute for a sandbox ([Securing DuckDB](https://duckdb.org/docs/2.0/operations_manual/securing_duckdb/overview)). Examples: `sniff_csv` read files in spite of `enable_external_access = false` ([CVE-2024-41672](https://nvd.nist.gov/vuln/detail/CVE-2024-41672)); ClickHouse had file reads through dictionaries, header injection through `url()`, and code execution through its library bridge ([security changelog](https://clickhouse.com/docs/whats-new/security-changelog), [CVE-2025-1385](https://nvd.nist.gov/vuln/detail/CVE-2025-1385)).

| Threat | Control here | State |
| --- | --- | --- |
| Local files, `COPY`, `ATTACH` | One `SELECT` only, function allowlist (608 allowed, 534 denied, a test fails on a new one), `allowed_paths`, external access off | Holds: `aqs-worker/tests/isolation.rs`, `tests/functions.rs` |
| SSRF, tenant to tenant | Exact signed URLs in `allowed_paths`; engine on an internal network with only a gateway | Holds since SEC-12 |
| Extensions | Signed `httpfs` only, installed and checksummed in the image; auto-install, auto-load and community extensions off (`engine.rs:128-130,154`) | Holds |
| Changing settings back | `lock_configuration` (`engine.rs:180`); `SET` is no `SELECT` | Holds |
| `allowed_paths` also allows writing | Signed for `GET` only; `COPY` refused | Holds |
| Code execution in DuckDB | Separate process, seccomp, container without capabilities | Holds since SEC-08. Landlock is optional: SEC-11 |

### 2. SQL and parser differentials

| Threat | Control here | State |
| --- | --- | --- |
| Validator and engine disagree | DuckDB's own parser through `json_serialize_sql` (`policy.rs:61`); unknown node types refused | Holds: 44,166 random statements, none read a dataset without a grant |
| CTE names that hide catalog views, Unicode folding | Exact scopes, ASCII folding (`policy.rs:89-174`) | Holds |
| Several statements | `policy.rs:81` | Holds |
| Injection into our own SQL | `sqlx` macros with bound values; `quote_str`, `quote_ident` in `engine.rs:76-83`; dataset names are validated | Holds |

### 3. Resource exhaustion

The engine is well contained. **The server was the weak spot**, since it is shared by all tenants and limited to 2 GB (`compose.yaml`).

| Threat | Control here | State |
| --- | --- | --- |
| Joins, recursion, regular expressions | Deadline, interrupts, then `SIGKILL` by the guard; DuckDB uses RE2 | Holds: `lifecycle.rs` `a_query_that_ignores_interrupts_is_killed` |
| Memory or disk of the engine | `memory_limit`, spill quota, container limit; the engine is killed first | Holds |
| Deep nesting | JSON depth of 128 (`policy.rs:65`) | Holds |
| Large results in server memory | Rows, segments and pages limited in bytes; a gate for every read | Holds since SEC-02, SEC-03, SEC-04 |
| Growing metrics | Labels from fixed sets only | Holds since SEC-01 |
| Slow clients | Idle timeout and a minimum average speed | Holds since SEC-05 |
| Too many requests | Token bucket per project and organization, and per address for unknown keys | Holds since SEC-06, SEC-07 |
| Blocked async runtime | Encoding on `spawn_blocking`; the engine is another process | Holds |

### 4. Tenants and access

| Threat | Control here | State |
| --- | --- | --- |
| Reading another project's rows or files | Project filter and row-level security; a worker is never bound again to another project | Holds: `aqs-cli/tests/isolation.rs` `projects_never_meet` |
| Cache mix-ups | Keys contain project, query or random IDs; workers matched by the whole binding (`pool.rs:334`) | Holds |
| Another key's query | `api/queries.rs:188` `load`; not found and not allowed look the same | Holds |
| Forged cursors, moved ciphertext | HMAC and AES-GCM bound to the query | Holds: 800,000 damaged cursors and tokens, none accepted as a cursor |
| Raising own limits | `org_admin` sets limits up to the operator's maximums | Since SEC-07; the operator has to set them |
| Lying worker | Statistics bounded, time measured by the server | Holds since SEC-10 |

### 5. Rust and FFI

Known cases include panics reachable from requests and unsound helper crates. No `src` file of the workspace contains `unsafe`. FFI is in `duckdb` and `libduckdb-sys`, linked by `aqs-worker` only (`scripts/check-boundary.sh`).

| Threat | State |
| --- | --- |
| Memory errors at the DuckDB boundary | None found by AddressSanitizer. DuckDB itself was not instrumented |
| Panic from input | Holds since SEC-09. All other `unwrap`, `expect`, indexing and arithmetic in production code was triaged |
| Locks after a panic | `lock_unpoisoned` everywhere |

### 6. Supply chain

| Threat | Control here | State |
| --- | --- | --- |
| Known vulnerabilities | `cargo deny` nightly, `scripts/scan_images.sh` nightly | None in our crates and our image on 2027-01-01; unsound and unmaintained crates are reported too since SEC-13. The nginx and PostgreSQL images have 50 high entries and no critical one, in BusyBox and in `gosu`, which only drops root. Their tags had no newer build that day |
| Replaced crates, images, actions | `Cargo.lock` with 457 checksums, all from crates.io; images by digest; actions by commit | Holds |
| Malicious build scripts | 67 build scripts and 28 procedural macros run at build time without a sandbox; ours only watches `migrations` (`aqs-store/build.rs`) | Accepted |
| Store image | RustFS had a hard-coded token ([CVE-2025-68926](https://nvd.nist.gov/vuln/detail/CVE-2025-68926)) and unchecked upload policies ([CVE-2026-27607](https://nvd.nist.gov/vuln/detail/CVE-2026-27607)) | None of the [newest 20 advisories](https://github.com/rustfs/rustfs/security/advisories), read on 2027-01-01, covers 1.1.0, and it is newer than all their fixes |
| `h2` empty frames ([RUSTSEC-2026-0258](https://rustsec.org/advisories/RUSTSEC-2026-0258)) | `h2` 0.4.21, fixed since 0.4.16 | Holds |

### 7. API, secrets and disclosure

| Threat | Control here | State |
| --- | --- | --- |
| Internal details in errors | `ApiError`; database errors become `INTERNAL`; URLs removed from engine errors | Holds: `errors_do_not_reveal_file_urls` |
| Secrets in logs | `Debug` of the configuration hides them (`config.rs:185-195`); cursors are not in the proxy log | Holds |
| Secrets in the repository | `gitleaks` over 71 commits | None |
| Large bodies | 2 MB for JSON, 10 GB for uploads | Holds |
| Containers | Read-only, few or no capabilities, no new privileges | Holds since SEC-12 |

## Accepted risks

- **A kernel exploit leaves the container.** Known: no open sign-up before gVisor or microVMs (`docs/requirements.md`).
- **The server alone waits for request headers without a limit.** Known: nginx has one (`nginx.conf.template:30`), and Compose binds the API to 127.0.0.1. Do not expose the server without the proxy.
- **Seccomp is a list of refused calls,** not of allowed ones (`sandbox.rs:89`).
- **Signed URLs outlive a revoked grant** by up to 2 hours.
