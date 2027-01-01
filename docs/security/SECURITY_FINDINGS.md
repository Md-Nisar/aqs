# Security findings

Review of commit `97da2ad`, finished on 2027-01-01. Status: **all 13 fixed on the same day**, with some [remaining risks](#remaining-risks). Background: [THREAT_MODEL.md](THREAT_MODEL.md).

Locations, attacks and evidence below describe the reviewed commit, before the fixes.

**Isolation held; availability did not.** No way was found to read another tenant's data, to run forbidden SQL or to leave the sandbox. But one tenant, and in one case a stranger without a key, can use up the memory of the one server that all tenants share.

| ID | Severity | Finding | Who can do it | Evidence | Fixed in |
| --- | --- | --- | --- | --- | --- |
| [SEC-01](#sec-01) | High | Made-up HTTP methods fill the server's memory | Anyone, no key | Reproduced | `bc3a3e3` |
| [SEC-02](#sec-02) | High | Arrow pages have no limit in bytes | Any project key | Reproduced: server killed at 2 GB | `bc3a3e3` |
| [SEC-03](#sec-03) | High | One row can become a JSON answer of any size | Any project key | Reproduced: one request reached 2 GB | `bc3a3e3` |
| [SEC-04](#sec-04) | High | Reads of inline results are not limited in number | Any project key | Reproduced: 60 at once | `bc3a3e3` |
| [SEC-05](#sec-05) | Medium | Dripping uploads block uploads of every project | One organization key, or keys of 4 projects | Reproduced | `02886f2` |
| [SEC-07](#sec-07) | Medium | An organization sets its own limits, some without a maximum | `org_admin` key | Reproduced | `02886f2` |
| [SEC-06](#sec-06) | Low | Every wrong key costs a database transaction | Anyone, no key | Reproduced | `02886f2` |
| [SEC-08](#sec-08) | Low | The sandbox lets the engine signal other processes | Compromised engine | Reproduced | `02886f2` |
| [SEC-09](#sec-09) | Low | A crafted audit cursor panics the handler | Project admin key | Reproduced | `02886f2` |
| [SEC-10](#sec-10) | Low | A worker can report too little compute time | Compromised engine | Code | `02886f2` |
| [SEC-11](#sec-11) | Low | `require_sandbox` starts without Landlock | Needs another flaw | Code | `02886f2`, `f3198eb` |
| [SEC-12](#sec-12) | Low | Workers reach the whole object store service | Compromised engine | Code | `f3198eb` |
| [SEC-13](#sec-13) | Low | The dependency check misses unsound crates | Needs another flaw | Tool output | `02886f2`, `f3198eb` |

**Severity.** Critical: data of other tenants, or code execution outside the sandbox. High: one ordinary caller stops the service for everyone. Medium: needs several keys or a special role, or only part of the service is affected. Low: needs another flaw first, or harms only the caller.

The `[SEC-01]` in `deny.toml` is from an earlier review and has nothing to do with the IDs here.

## Regression tests

SEC-01 to SEC-11 have tests named after them that fail without the fix. They run with all others in `scripts/test.sh` and so in CI:

- `crates/aqs-cli/tests/security_findings.rs`: the real server, worker, database and store
- `crates/aqs-cli/tests/hostile_worker.rs`: a worker that lies about its time (SEC-10)
- `crates/aqs-worker/tests/security_findings.rs`: the sandbox (SEC-08)
- `crates/aqs-worker/tests/landlock.rs`: an engine in a kernel without Landlock (SEC-11)
- `scripts/deployment_test.py`: the gateway and the read-only containers (SEC-12)

Forbidden SQL, file access, extensions and access to other tenants held during the review. Their tests are `isolation.rs`, `functions.rs`, `sandbox.rs` and `fuzz.rs` in `aqs-worker`, and `isolation.rs` in `aqs-cli`.

| Measured | Before | After |
| --- | --- | --- |
| Metric labels from 500 made-up methods | 500, `/metrics` 35 MB | 1, `/metrics` 1 KB |
| Largest Arrow page of the same result | 195 MB | 12 MB |
| Server with 8 slow readers | 2,029 MB | 288 MB |
| Server with every download place taken by slow readers | Killed at 2 GB by 7 | 1,137 MB with 32 |
| Inline downloads at once in one project, 5 MB or more each | 60 | 6 |
| Transactions for 1,000 wrong keys | 1,262 | 135 |

Memory is that of a debug build; a release build can differ somewhat. "After" is the worst of several runs; the recorded one is a little better for memory (222 and 1,045 MB). Raw output: [before](tool-output/reproductions.txt), [after](tool-output/after-fixes.txt).

## High

### SEC-01
**Made-up HTTP methods fill the server's memory**

- **Location:** `crates/aqs-server/src/api/mod.rs:222`, used at `:253-256`, `observe`
- **Attack:** HTTP allows any word as a method. `observe` runs before the login, also for unknown routes, and uses the method as a metric label. Each new word creates a counter and a histogram that stay until a restart. A stranger sends requests with ever new methods until the server runs out of memory. Long before that, `/metrics` is too large to scrape, and alerts stop working.
- **Evidence:** 500 requests without a valid key, with methods of 4,000 characters, made 500 labels and a `/metrics` answer of 35 MB. The nginx image from `compose.https.yaml` passed such a method on, with a minimal configuration. It refused one that contained digits.
- **Cause:** a label with unlimited values from untrusted input.
- **Fix:** Unknown methods are `OTHER` in labels, log and span (`method_label`).

### SEC-02
**Arrow pages have no limit in bytes**

- **Location:** `crates/aqs-server/src/results.rs:190-199` `ResultSink::batch`; `:303` `page`; `:370` `arrow_stream`; `crates/aqs-server/src/api/queries.rs:486-495` `results`
- **Attack:** a result is cut into segments of 16 MB, but only between batches. One batch of 2,048 rows may have 256 MB (`stream.rs:50`). A page has a limit in rows, not in bytes, and its copy stays in memory until the client has read it. A tenant runs one query with wide rows and downloads the result several times, slowly.
- **Evidence:** a result of 13 KB in the store became an Arrow page of 195 MB. Eight slow readers of one project took the server from 74 MB to 2,029 MB. With rows of 120,000 characters and a limit of 2 GB, as in `compose.yaml:91`, the kernel killed the server at the seventh download.
- **Cause:** the gate for reads counts downloads and assumes 16 MB for each (`config.rs:64`).
- **Fix:** Workers cut batches at 8 MB. One Arrow message, and so one row, may have 16 MB instead of 256 MB. Segments end before their limit, not after it.

### SEC-03
**One row can become a JSON answer of any size**

- **Location:** `crates/aqs-server/src/json.rs:60-66` `rows`; `crates/aqs-server/src/api/queries.rs:205-213` `json_page`; `:330` `respond`
- **Attack:** the limit of 4 MB for a page is checked only between rows, so the first row is always written whole. JSON writes a control character as six characters. One value made of them is enough, and `wait_ms` returns the page with the query itself.
- **Evidence:** a value of 40 MB gave an answer of 228 MB and a peak of 561 MB. A value of 160 MB took the server to its 2 GB limit with one request. The server survived that; two at the same time were not tried.
- **Cause:** no limit inside a row.
- **Fix:** `json::size` computes the most a row can take before it is encoded. Above 8 MB the answer is `RESULT_TOO_LARGE` and suggests Arrow.

### SEC-04
**Reads of inline results are not limited in number**

- **Location:** `crates/aqs-server/src/api/queries.rs:201` `json_page`, `:488` `results`; `crates/aqs-server/src/results.rs:165` `finish`
- **Attack:** a result is kept inline when it has up to 1 MB *compressed*. It can be 16 MB uncompressed. Reads of inline results skip the gate, so a tenant can open as many slow downloads as its request rate allows: 100 at once and 50 more each second.
- **Evidence:** 60 downloads of one project ran at once, where 8 is the limit for stored results. Memory went from 65 MB to 952 MB. At that rate about 130 reach 2 GB; that many were not tried.
- **Cause:** the exception for inline results assumes that they are small.
- **Fix:** The size before compression decides whether a result is inline. Every read takes a place; small ones a part of one, from a budget of their own, so that slow downloads do not hold up ordinary queries. Since [#62](https://github.com/Md-Nisar/aqs/issues/62) a read of an inline result also loads it only after it has a place: 600 readers at once took the server from 66 MB to 734 MB before, and to at most 167 MB now.

## Medium

### SEC-05
**Dripping uploads block uploads of every project**

- **Location:** `crates/aqs-store/src/objects.rs:109` `put_stream`; `crates/aqs-server/src/api/datasets.rs:234` `upload`; `crates/aqs-server/src/config.rs:165-167`
- **Attack:** an upload ends only when nothing arrives for 30 seconds. One byte every 29 seconds keeps its place for years. 32 places serve all projects and 8 one project, so 4 projects are enough. An `org_admin` can create any number of projects. Places for downloads have the same problem (`api/queries.rs:494`).
- **Evidence:** four projects with 8 dripping uploads each. After more than 6 idle timeouts, a fifth project still got `429`.
- **Why Medium:** queries keep working.
- **Cause:** a limit for silence but none for slowness.
- **Fix:** Uploads and answers need 64 KB per second on average after the first 30 seconds (`put_stream`, `paced.rs`). Time that the store takes does not count against an upload.

### SEC-07
**An organization sets its own limits, some without a maximum**

- **Location:** `crates/aqs-core/src/limits.rs:44-56` `validate`; `crates/aqs-server/src/api/admin.rs:306` `put_limits`
- **Attack:** with its `org_admin` key a customer sets `requests_per_second` and `request_burst` to 2 billion, which turns the rate limit off, and `max_result_bytes` to any number. It can also take the quotas off, and give its projects `weight` 1000 and `max_running` 1000, and so nearly all workers.
- **Evidence:** the largest possible values were accepted with `200`.
- **Why Medium:** it matters when one installation serves several organizations. If you run the only organization, it is Low.
- **Cause:** operator and customer share one role.
- **Fix:** `AQS_MAX_LIMITS__…` is the most that an organization may set. It also holds for new projects and for limits saved earlier, and since [#63](https://github.com/Md-Nisar/aqs/issues/63) the highest request rate holds for organization keys. The two quotas can be forced this way.

## Low

### SEC-06
**Every wrong key costs a database transaction**

- **Location:** `crates/aqs-server/src/app.rs:176-188` `authenticate`; `crates/aqs-server/src/api/mod.rs:194` (rate limit only for project keys)
- **Attack:** a key that looks right but is unknown is looked up in PostgreSQL every time. A stranger competes with real requests for 20 connections. Organization keys have no rate limit either.
- **Evidence:** 1,000 wrong keys caused 1,262 transactions, background work included, and no `429`.
- **Why Low:** the lookup is short, and nginx allows 100 requests per second and address. Guessing a key of 256 bits is hopeless.
- **Fix:** Unknown keys: 4 lookups at once, and for each address 10 per second with a burst of 100. Keys that were good before are not affected. Organization keys have a rate limit of 50 per second.

### SEC-08
**The sandbox lets the engine signal other processes**

- **Location:** `crates/aqs-worker/src/sandbox.rs:101-102` `limit_syscalls`
- **Attack:** `kill` and `tkill` are refused, but `tgkill`, `rt_sigqueueinfo` and `rt_tgsigqueueinfo` are not. A compromised engine can signal processes of the same user, such as the guard that enforces deadlines.
- **Evidence:** all three calls were allowed for another process.
- **Why Low:** in the container the guard is PID 1, which the kernel protects from signals it does not handle, and the worker is replaced.
- **Fix:** The two calls are refused, and `tgkill` works only for the own process.

### SEC-09
**A crafted audit cursor panics the handler**

- **Location:** `crates/aqs-store/src/records.rs:108` `list_audit`, from `GET /v1/audit-logs?before=`
- **Attack:** `before` is a UUID with a time in it. Five seconds are added to that time. With a time at the end of the year 9999, the addition panics.
- **Evidence:** the server logged `resulting value is out of range`, and the client got no answer.
- **Why Low:** only the connection of the caller ends.
- **Fix:** `checked_add`.

### SEC-10
**A worker can report too little compute time**

- **Location:** `crates/aqs-server/src/stream.rs:125` `plausible`; `crates/aqs-server/src/scheduler.rs:362`
- **Attack:** the quota counts the time that the worker reports. The server limits it from above only. A compromised engine reports 0 and computes for free.
- **Evidence:** from the code, not reproduced. Failed queries are measured by the server (`scheduler.rs:291`).
- **Fix:** The server measures the time, without the time that saving the result takes.

### SEC-11
**`require_sandbox` starts without Landlock**

- **Location:** `crates/aqs-worker/src/sandbox.rs:24-26` `confine`
- **Attack:** on a kernel without Landlock, one layer is missing. The setting says "require", but the worker only prints a line. An operator does not notice.
- **Evidence:** from the code. `docs/architecture.md:83` says "Landlock where available", so this is known but easy to miss.
- **Fix:** `AQS_WORKER__REQUIRE_LANDLOCK` refuses to start without Landlock; off by default. There is no metric.

### SEC-12
**Workers reach the whole object store service**

- **Location:** `compose.yaml:52`; no `read_only` for `postgres` (`:18`) and `storage` (`:39`)
- **Attack:** the bundled store is in the workers' network. A compromised engine has no credentials, but reaches every port and function of the store that needs no login. RustFS had a critical flaw of that kind, [CVE-2025-68926](https://nvd.nist.gov/vuln/detail/CVE-2025-68926), fixed before 1.1.0. The AWS setup has a gateway that passes only signed reads; the bundled setup has not.
- **Evidence:** from the configuration.
- **Fix:** Workers reach only `s3-gateway`, which passes on `GET` and `HEAD` of objects in one bucket. `postgres` and `storage` are read-only.

### SEC-13
**The dependency check misses unsound crates**

- **Location:** `deny.toml:4-8`; `Cargo.toml:23`
- **Problem:** `cargo deny check` passes, while `cargo audit` reports 12 warnings: 9 unsound functions in `heapless` 0.7.17, and `atomic-polyfill`, `chrono` and `chrono-tz` without a maintainer. `heapless` comes from a default feature of `postcard` that AQS does not use, and nothing calls it. The same comment in `deny.toml` says that `seccompiler` is archived, while `docs/architecture.md:105` says "Maintained".
- **Fix:** `heapless` and `atomic-polyfill` are gone. `cargo deny` reports unsound and unmaintained crates; `chrono` and `chrono-tz` are exceptions with a reason, because Arrow needs them. Unsafe code in our crates is now a lint error.

## Remaining risks

- **Results stored before the fix** keep their size. Reading them can take as much memory as before. They expire after 24 hours; delete them earlier if customers do not trust each other.
- **Keys of four projects can still take all 32 places** for uploads or large downloads, but only by really moving data, at about 2 MB per second together.
- **`AQS_MAX_LIMITS__…` has generous defaults.** So `org_admin` keys are for the operator, and customers get the `admin` key of a project ([operations](../operations.md#the-most-an-organization-may-set)). Set `MAX_RUNNING`, `WEIGHT` and the quotas before that changes. They count for each project, and the number of projects is not limited.
- **Without `AQS_TRUST_FORWARDED_FOR` behind a proxy,** all clients share one address. A flood of wrong keys can then delay keys that the server has not seen since its start.
- **`seccompiler` is archived, and the filter is a list of refused calls.** An allowlist is the next step for the sandbox. gVisor or microVMs stay required before open sign-up.

Changes that users notice: a row above 16 MB now fails its query or import, a row above about 8 MB cannot be read as JSON, and very slow transfers are cut off.

## Observations, not findings

- `x-request-id` from the client goes into the audit log, limited to 64 safe characters.
- Idempotency keys are shared by the keys of a project, so one key can learn that another has used a value.
- **Fixed:** `deploy/postgres-roles.sh:5` passed passwords as arguments of `psql`, visible to processes in that container while it is set up. It now reads them from the environment.
- **Fixed:** row counts from Parquet files were summed without a check (`crates/aqs-store/src/datasets.rs`, `finish_version`). At worst a wrong number was shown. The sum now stops at the largest number; test: `row_counts_that_files_make_up_do_not_overflow`.

## Tools and triage

Everything ran locally. Network access was used only to fetch tools, rules, images and advisories. Compact outputs: [`tool-output/`](tool-output/).

| Tool | Result | Triage |
| --- | --- | --- |
| `scripts/test.sh` | 107 passed | Baseline, before any change |
| `cargo audit` 0.23.0 | 0 vulnerabilities, 12 warnings | SEC-13 |
| `cargo deny` 0.22.3 `check` | Passes | SEC-13; 19 duplicate crates are harmless |
| `Cargo.lock`, build scripts | 457 registry crates, all with checksums; 67 build scripts, 28 procedural macros | Our only build script watches `migrations` |
| `gitleaks` 8.30.0, 71 commits | No leaks | |
| `semgrep` 1.190.0, 7 rule sets | 7 results | No finding: 4 in test scripts, `add-mask` in CI for a throwaway key, the worker starting its own program, and `$host` behind a fixed `server_name` |
| `cargo clippy`, pedantic and panics | No errors | Each `unwrap`, `expect`, index and sum in production code was read: SEC-09. The rest is style |
| Count of `unsafe` | 0 in our sources; 218 of 338 linked crates have some | A text search. `cargo geiger` could not build with this toolchain |
| Miri | `aqs-core`: 8 of 9 pass | The ninth compares clock times within 5 seconds and is too slow in Miri; no undefined behaviour. `aqs-protocol` did not finish in time: see the follow-up |
| AddressSanitizer with leak check | 14 tests of `aqs-worker` pass, with 60 s of random SQL | DuckDB itself was not instrumented. ThreadSanitizer: see the follow-up |
| `scripts/fuzz.sh 20261231 180` | SQL (44,166 statements), messages and files pass | |
| Damaged keys and cursors | 800,000, none accepted, no panic | Test not kept |

Not done: `cargo-fuzz` (the repository's own fuzz tests cover the same inputs) and image scans (they run nightly in CI).

### After the fixes

| Check | Result |
| --- | --- |
| Full test suite | 123 passed, none ignored |
| `deployment_test.py`, `aws_test.py --local`, `https_test.py` | Passed, with a stand-in image around a debug build. **The real image was not built here;** CI does that |
| `cargo clippy` with `-D warnings`, `cargo fmt --check` | Clean |
| `cargo audit` | 0 vulnerabilities; 2 unmaintained crates instead of 12 warnings |
| `cargo deny check` | Passes with the stricter rules and 2 exceptions |
| `gitleaks`, 73 commits | No leaks |
| Fuzzing, new seed, 45 to 60 s each | SQL, messages and files pass |

### Follow-up

Compact output: [`follow-up.txt`](tool-output/follow-up.txt).

| Check | Result |
| --- | --- |
| Miri, `aqs-protocol` | 4 of 4 pass. Size limits were lowered in a copy, because the full size takes Miri over 10 minutes |
| AddressSanitizer with leak check | 14 tests of `aqs-worker` pass, with 60 s of random SQL |
| ThreadSanitizer, server only | **No race in our code.** All reports are one false alarm, explained below |
| `semgrep` | The same 7 results, no finding |
| RustFS advisories | The newest 20 were read. None covers 1.1.0 |

ThreadSanitizer has two blind spots here. Each was confirmed with a program of a few lines:

- It does not see that a duplicate of an `epoll` descriptor belongs to the same `epoll`. So it reports a race whenever Tokio registers a socket in one thread and receives its event in another.
- It holds back signals from a thread that sleeps, so the server never gets `SIGTERM`. **Graceful shutdown was therefore not checked for races.** The tests that need it pass in a normal build.

The memory tests (SEC-02 to SEC-04) were left out, and one test failed on a time limit because everything is slower. DuckDB is not instrumented in either sanitizer.

`clippy` ran with `--no-default-features`, as in CI: `--all-features` compiles DuckDB from source.

## Checklist for CI and releases

| When | Check | Where |
| --- | --- | --- |
| Every commit | `cargo fmt --check`, `cargo clippy … -D warnings` | `ci.yml` |
| Every commit | `scripts/test.sh`, with the `sec_…` tests and the isolation suites | `ci.yml` |
| Every commit | `cargo deny check`: vulnerable, unsound and unmaintained crates, licences, sources | `ci.yml` |
| Every commit | `scripts/deployment_test.py`, `aws_test.py --local`, `https_test.py` | `ci.yml` |
| Every night | `scripts/fuzz.sh` with a new seed, `scripts/scan_images.sh`, `cargo deny check` | `ci.yml` |
| Before a release | `gitleaks git .` and `cargo audit` | By hand |
| On a DuckDB update | Isolation, function list and fuzz suites; read its security notes | By hand |
| On a new exception in `deny.toml` | Write the reason, and check whether the code is reachable | Review |
| On a new public setting or endpoint | Is it limited in bytes, number and time? What does a caller without a key reach? | Review |
