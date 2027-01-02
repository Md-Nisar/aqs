# Repository audit

Audit of commit `1aa87d6` on 1 January 2027, after an earlier review that day had fixed 13 other findings ([SECURITY_FINDINGS.md](../../docs/security/SECURITY_FINDINGS.md), `SEC-01` to `SEC-13`). New findings are `AUD-01` to `AUD-16`; the red team run found the last two.

**Separation of tenants held again. What the earlier review had missed is mostly availability and detection:** one project could still take the memory, the database connections or the disk that all projects share, and nobody would have seen an attack coming.

- [What was inspected](#what-was-inspected)
- [Findings](#findings)
- [What held](#what-held)
- [Scanners, and what they are worth here](#scanners-and-what-they-are-worth-here)
- [Limits of this audit](#limits-of-this-audit)

## What was inspected

All files of the repository were read: six Rust crates, migrations, containers, proxy templates, scripts, CI and documents.

| Asked for | What is there |
| --- | --- |
| Architecture | API server (trusted), sandboxed DuckDB workers, PostgreSQL, S3 store. See [THREAT_MODEL.md](THREAT_MODEL.md) |
| Frontend | **None.** JSON and Arrow answers only, no HTML, no cookies. So no session, and CSRF has nothing to ride on |
| APIs | 33 operations, all in [openapi.json](../../docs/openapi.json); a test compares the list with a table of who may call each |
| Login and rights | Bearer keys with 256 random bits, stored as SHA-256; roles `org_admin`, `admin`, `writer`, `reader`; grants per dataset |
| Database | PostgreSQL with row-level security per project, a service role without ownership, queries checked at compile time |
| Uploads and storage | Parquet and CSV up to 10 GB, opened only in the sandbox; unguessable prefixes; signed read-only addresses |
| Integrations | S3 or a compatible store; Let's Encrypt. No webhooks, no payment, no mail, no identity provider |
| Dependencies and secrets | `Cargo.lock`, images by digest, actions by commit, secrets in `.env` outside git |
| Logs and monitoring | JSON logs, Prometheus metrics, alert rules, an append-only audit log |
| AI or LLM parts | **None.** No model, prompt, embedding or agent, and no such crate in `Cargo.lock`. [What that means](THREAT_MODEL.md#ai) |

| Critical journey | Path | Weak points found |
| --- | --- | --- |
| Create a project, hand out keys | `/v1/projects`, `/v1/keys` | AUD-10, AUD-11, AUD-12 |
| Load data | create, upload, commit | AUD-05, AUD-10 |
| Query and read results | submit, wait, page | AUD-01 to AUD-04, AUD-06 |
| Share data | grants | None |
| Watch use and limits | `/v1/usage`, `/v1/quotas` | AUD-07 |
| Notice and stop an attack | logs, metrics, audit log, revocation | AUD-08 to AUD-11, AUD-14 |

## Findings

**High:** one ordinary caller harms everyone. **Medium:** needs more than that, harms only part of the service, or blinds the defence. **Low:** needs another flaw or a mistake first.

| ID | Severity | Finding | Who | Evidence | State |
| --- | --- | --- | --- | --- | --- |
| [AUD-01](#aud-01) | High | The list of queries loads the SQL of each one | Any project key | Reproduced | Fixed, retested |
| [AUD-02](#aud-02) | Medium | A restart loads the SQL of all waiting queries | Keys of about 20 projects, or one with a longer queue | Reproduced | Fixed, retested |
| [AUD-03](#aud-03) | High | Unfinished JSON bodies pile up without an end | Any project key | Reproduced | Fixed, retested |
| [AUD-04](#aud-04) | High | The columns of a result can have any size | Any project key | Reproduced | Fixed, retested |
| [AUD-05](#aud-05) | Medium | Lists without pages | Writer key | Reproduced | Fixed, retested |
| [AUD-06](#aud-06) | Medium | SQL text does not count against the storage quota | Any project key | Reproduced | Fixed, retested |
| [AUD-07](#aud-07) | Medium | Reports take all database connections | Project admin key | Reproduced | Fixed, retested |
| [AUD-08](#aud-08) | Medium | The access log does not say who made a request | Helps every attacker | Reproduced | Fixed, retested |
| [AUD-09](#aud-09) | Medium | No alert for guessing, probing or flooding | Helps every attacker | Rules read | Fixed, tested |
| [AUD-10](#aud-10) | Low | A deletion is not audited; nobody can read the organization's audit log | Writer key | Reproduced | Fixed, retested |
| [AUD-11](#aud-11) | Medium | A leaked organization key cannot be revoked | Whoever has it | Code read | Fixed, tested |
| [AUD-12](#aud-12) | Low | Keys cannot have an end | Whoever finds an old key | Code read | Fixed, tested |
| [AUD-13](#aud-13) | Info | No Content-Security-Policy | n/a | Reproduced | Fixed, retested |
| [AUD-14](#aud-14) | Low | Container logs grow until the disk is full | Anyone, no key | Configuration read | Fixed, checked |
| [AUD-15](#aud-15) | Medium | A few projects block the requests of all others | Keys of 4 projects | Reproduced | Fixed, retested |
| [AUD-16](#aud-16) | Medium | The first wave of an attack raises no alert | Helps every attacker | Reproduced | Fixed, retested |

Each reproduction is a test in [`audit_findings.rs`](../../crates/aqs-cli/tests/audit_findings.rs). Those of AUD-01 to AUD-08, AUD-10 to AUD-13 and AUD-16 ran against the unchanged code and failed there; AUD-15 came with the first fix of AUD-03 and failed on that. [Output](../evidence/audit-findings.txt). Memory is that of the whole server process in a debug build; the limit in `compose.yaml` is 2 GB.

| Measured | Before | After |
| --- | --- | --- |
| AUD-01: server during 6 lists of 60 queries | 759 MB | 134 MB, of which 134 MB when idle |
| AUD-02: server at a start with 150 waiting queries | 351 MB | 56 MB |
| AUD-03: server with 300 unfinished bodies of 2 MB | 658 MB | 74 MB |
| AUD-04: status answer for a query of 20 KB | 12.4 MB | 0.1 MB, query refused |
| AUD-05: `GET /v1/datasets` with 20,000 datasets | 79 MB | 4 MB a page |
| AUD-06: text stored under a quota of 20 MB | 76 MB | 19 MB |
| AUD-07: failed requests of another project, slowest | 4 of 10, 3.0 s | 0 of 10, 0.01 s |
| AUD-15: short request while 6 projects send long ones | 4.5 s | 0.02 s |

### AUD-01
**The list of queries loads the SQL of each one** · High

- **Where:** `crates/aqs-store/src/queries.rs`, `list_queries`
- **Evidence:** `GET /v1/queries` never shows SQL, but read `sql_encrypted` of up to 200 rows, each up to 2 MB. Six lists at once took the server from 135 to 759 MB, for answers of 20 KB. A full list would be 400 MB for each request.
- **Attack:** a tenant sends 200 long queries, cancels them and asks for the list a few times in parallel. The kernel ends the server at 2 GB, and the running queries of all tenants with it.
- **Business impact:** any customer, or one leaked key, can take the service down for all customers, again and again, at no cost.
- **Fix:** lists, status and recovery no longer read the text. `query_text` loads it for the one query that needs it.

### AUD-02
**A restart loads the SQL of all waiting queries** · Medium

- **Where:** `recover_queries` in the same file
- **Evidence:** 150 waiting queries of 1.9 MB: 351 MB at the start. 50 may wait in each project by default, so 20 projects reach 2 GB.
- **Attack:** fill the queues, then cause or await a restart. The server runs out of memory before it is ready, restarts and fails again.
- **Business impact:** the outage does not end by itself. Somebody has to edit the database.
- **Fix:** recovery reads only ID, project and deadline.

### AUD-03
**Unfinished JSON bodies pile up without an end** · High

- **Where:** `Body` in `crates/aqs-server/src/api/mod.rs`
- **Evidence:** 300 requests that stop one byte before the end of a 2 MB body: 59 to 658 MB, and they stayed. Uploads had limits for this since SEC-05, other bodies had none. nginx ends a silent body after 30 s, but not one that sends a byte now and then.
- **Attack:** open such requests within the rate limit and keep them open. 1,000 fill the server.
- **Business impact:** as AUD-01.
- **Fix:** a body takes a place by its size, with separate places for those up to 64 KB (see [AUD-15](#aud-15)). It has 15 s, and a second more for each 64 KB. Ended ones count in `aqs_slow_bodies_total`.

### AUD-04
**The columns of a result can have any size** · High

- **Where:** `crates/aqs-server/src/scheduler.rs` `finish`; `api/queries.rs` `get`
- **Evidence:** a type that doubles in each step makes column types of many MB from short SQL: 80 KB of SQL gave a status answer of 49.6 MB, each time, for as long as the query exists. 20 KB gave 12.4 MB. It counted against no limit: not the result size, not the quota, not the places for reads. It stayed after the result expired.
- **Attack:** one such query, then `GET /v1/queries/{id}` in parallel with a slow connection.
- **Business impact:** as AUD-01; the database also grows without the quota noticing.
- **Fix:** at most 1 MB of columns, else `RESULT_TOO_LARGE`. Columns count as part of the result. Large ones go when the result expires. Status answers and lists above 64 KB take a place like results.

### AUD-05
**Lists without pages** · Medium

- **Where:** `GET` of datasets, files, versions, grants, keys and projects
- **Evidence:** 20,000 datasets with descriptions of 4,000 characters: 79 MB in one answer.
- **Attack:** a `writer` key creates datasets for some minutes, then asks for the list in parallel.
- **Business impact:** slow or lost service; large customers would reach this without bad intent.
- **Fix:** pages of 1,000, or 100 versions, with `next`. **This changes the API:** clients with longer lists must follow `next`.
- **Later ([#53](https://github.com/Md-Nisar/aqs/issues/53)):** a page was still built before its request waited for a place, and 1,000 descriptions can be 23 MB as JSON. 40 lists at once took the server from 60 to 1,134 MB. Now a list takes a place before it is read, 2 for each project and 8 for the server, and a page of datasets ends at about 2 MB: 88 MB.

### AUD-06
**SQL text does not count against the storage quota** · Medium

- **Where:** `crates/aqs-store/src/quotas.rs`
- **Evidence:** with a quota of 20 MB, all of 40 long queries were accepted and left 76 MB of text, kept for 30 days. 50 requests a second would allow 8 TB a day.
- **Attack:** send long queries and cancel them until the disk of PostgreSQL is full.
- **Business impact:** a full database stops everything, and backups grow with it.
- **Fix:** the size of each text is saved and counted. When the quota is used up, SQL above 64 KB gets `QUOTA_EXCEEDED`. **Quotas are off by default,** see [R-03](RISK_REGISTER.md).
- **Later ([#60](https://github.com/Md-Nisar/aqs/issues/60)):** shorter SQL had no limit: a project with a quota of 1 MB could store 12 MB, and more. Now it gets 64 MB beyond the quota, which only text uses up, so a full project can still read its data. Also, a project that sent long SQL all the time never noticed that it was full, because each query kept the last sum for 10 more seconds.
- **Later ([#68](https://github.com/Md-Nisar/aqs/issues/68)):** results up to 1 MB had the same gap: 28 MB in 4 seconds with a quota of 1 MB. They get 256 MB beyond the quota.

### AUD-07
**Reports take all database connections** · Medium

- **Where:** `usage` and `quota_view` in `api/admin.rs`
- **Evidence:** 100 requests for `/v1/usage?days=366` over 6 million events: 4 of 10 requests of another project failed with `503`, the slowest took 3 s.
- **Attack:** a project with much history asks for its usage in a loop.
- **Business impact:** errors for other customers, which look like a database failure.
- **Fix:** one report at a time for a project, 4 for the server. Others wait, then get `429`.
- **Later ([#52](https://github.com/Md-Nisar/aqs/issues/52)):** PostgreSQL goes on when a client leaves, but the place was free at once. 50 reports that nobody waited for kept all 20 connections busy. The place now stays taken until the statement ends. Lists have places too, because `GET /v1/queries` with a filter that matches nothing reads all queries of the project.

### AUD-08
**The access log does not say who made a request** · Medium

- **Where:** `observe` in `api/mod.rs`
- **Evidence:** a refused request left `{"route":"/v1/keys","status":"403"}`: no address, no key, no project. The audit log has changes only, so reads by a stolen key left no trace that could be tied to it.
- **Attack:** probe or copy data with a stolen key. Nobody can tell later what was read.
- **Business impact:** after a leak, the extent is unknown, which is exactly what customers and regulators ask.
- **Fix:** `source`, `api_key`, `project` and `organization` in each line. No secrets, SQL or cursors.

### AUD-09
**No alert for guessing, probing or flooding** · Medium

- **Where:** `deploy/alerts.yml`
- **Evidence:** the counters existed, but 1 of 15 rules was about an attack (refused SQL).
- **Attack:** guess keys, try IDs, fill queues, for days.
- **Business impact:** customers notice before the operator does.
- **Fix:** six rules in the group `aqs-security`, unit tests for each in `deploy/alerts_test.yml`, run in CI, and [what to do](../../docs/operations.md#attacks).

### AUD-10
**A deletion is not audited; nobody can read the organization's audit log** · Low

- **Where:** `delete_file` in `api/datasets.rs`; `audit_logs` in `api/admin.rs`
- **Evidence:** after create, upload and delete, the log had create and upload. Entries such as `project.create` were written but no request could read them: `403`.
- **Attack:** a `writer` removes uploads of a colleague before the commit and denies it.
- **Business impact:** disputes cannot be settled.
- **Fix:** `dataset.delete_file` is audited. Organization keys read the entries of the organization, not those of its projects.

### AUD-11
**A leaked organization key cannot be revoked** · Medium

- **Where:** nothing in the API or the command line did it
- **Evidence:** `revoke_key` and `rotate_key` need a project, which these keys do not have. The only way was SQL by hand.
- **Attack:** whoever has the key creates projects, uses computing time, and raises limits, until somebody finds the right statement.
- **Business impact:** the most powerful key has the slowest answer to a leak.
- **Fix:** `aqs org-key list`, `create` and `revoke` for the operator, audited, effective within 10 s.

### AUD-12
**Keys cannot have an end** · Low

- **Where:** `create_key`, `rotate_key`
- **Evidence:** `expires_at` was only set by a rotation.
- **Attack:** a key in an old script or CI log still works after years.
- **Business impact:** each forgotten key is a standing risk; many customers' rules demand an end.
- **Fix:** `expires_in_secs` when a key is made, `expires_at` in the list. A rotation never extends the old secret. Without it a key has no end, as before.

### AUD-13
**No Content-Security-Policy** · Info

- **Evidence:** the header was missing. Answers are JSON with `nosniff`, so no attack is known.
- **Fix:** `default-src 'none'; frame-ancestors 'none'` on every answer.

### AUD-14
**Container logs grow until the disk is full** · Low

- **Where:** `compose.yaml`, `compose.https.yaml`
- **Evidence:** no `logging` option, and Docker's default driver has no limit. Each request makes a line in the proxy and the server, also without a key.
- **Attack:** a stranger sends 100 requests a second, which the proxy allows, for weeks; several addresses need days.
- **Business impact:** a full disk stops database and store.
- **Fix:** 5 files of 50 MB for each container.

### AUD-15
**A few projects block the requests of all others** · Medium

- **Where:** the first version of the fix of AUD-03. It was never released
- **Evidence:** all bodies shared 64 places, 16 for each project. With 6 projects sending 120 long bodies slowly, a short request of another project waited 4.5 s; at times it got `429`.
- **Attack:** one organization creates 4 projects and keeps their places full.
- **Business impact:** nobody else can send queries.
- **Fix:** bodies up to 64 KB have their own places. Filling the large ones takes 16 projects, the small ones too.

### AUD-16
**The first wave of an attack raises no alert** · Medium

- **Where:** all counters behind `deploy/alerts.yml`
- **Evidence:** in the first red team run, 247 failed logins, 144 refused queue places and 1,731 rate-limited requests raised no alert, although the thresholds are 100, 100 and 1,000. (Two more rules stayed silent because that run attacked too little.) Prometheus computes an increase only from a second value on, and a counter did not exist before its first event. Unit tests of the rules did not show this, because they start at 0.
- **Attack:** nothing special. Every first attack after a start or an upgrade was invisible.
- **Business impact:** alerts that look fine in every test and stay silent when needed.
- **Fix:** the server creates these counters with 0 at its start. A test reads the names from `alerts.yml`, so that new rules are covered too.

## What held

- **42 more attempts to leave the allowed SQL:** file, network, catalog, settings and secret functions, virtual columns, statements in statements. None read anything.
- **Access control:** each of the 33 operations with six kinds of key (`every_operation_checks_the_role`). Row-level security is the second layer.
- **Cryptography:** AES-GCM and HMAC bound to query and project, constant-time comparison, keys with 256 random bits.
- **Our own SQL:** bound values only; the few quoted names in the worker are validated.
- **Secrets:** hidden in `Debug`, not in the repository, not in a worker.
- **CI:** read-only token, actions by commit, no `pull_request_target`.

## Scanners, and what they are worth here

| Tool | Result | After looking at each |
| --- | --- | --- |
| `cargo audit`, 459 crates | 0 vulnerabilities, 2 unmaintained crates (`chrono`, `chrono-tz`) | Accepted in `deny.toml`. No fix exists yet |
| Trivy, `Cargo.lock`, Dockerfile, configuration | 0 | |
| Trivy, images | RustFS and distroless: 0. nginx: 9 high in each image. PostgreSQL: 3 high, and 30 high or critical in `gosu` | Not reachable: busybox `wget`, `httpd` and shell, which no request reaches, and a Go program that runs once at the start. No newer image exists; the nightly scan watches. [R-07](RISK_REGISTER.md) |
| Trivy, `aqs:local` | 1 high: glibc [CVE-2026-146838](https://security-tracker.debian.org/tracker/CVE-2026-146838), no fix for Debian 13 | Needs the locale `yi_US` and functions that our program does not import |
| gitleaks, 78 commits | 0 | The clone had 83 commits, so older history was not seen |
| Semgrep, 6 rule sets | 6 | All false or harmless: a fixed server name, scripts without a shell, a test that checks a refusal |

**No scanner found any of the 16 findings.** All came from reading the code, measuring and attacking.

## Limits of this audit

- One reader, one day. DuckDB, PostgreSQL, nginx and RustFS were not audited themselves.
- ARM64, AWS S3 and Let's Encrypt were not tested live.
- Kernel exploits and hardware side channels were not tried.
