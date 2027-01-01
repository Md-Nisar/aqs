# Security findings

Review of commit `97da2ad`, finished on 2027-01-01. Status: **all open; no production code has been changed.** Background: [THREAT_MODEL.md](THREAT_MODEL.md).

**Isolation held; availability did not.** No way was found to read another tenant's data, to run forbidden SQL or to leave the sandbox. But one tenant, and in one case a stranger without a key, can use up the memory of the one server that all tenants share.

| ID | Severity | Finding | Who can do it | Evidence |
| --- | --- | --- | --- | --- |
| [SEC-01](#sec-01) | High | Made-up HTTP methods fill the server's memory | Anyone, no key | Reproduced |
| [SEC-02](#sec-02) | High | Arrow pages have no limit in bytes | Any project key | Reproduced: server killed at 2 GB |
| [SEC-03](#sec-03) | High | One row can become a JSON answer of any size | Any project key | Reproduced: one request reached 2 GB |
| [SEC-04](#sec-04) | High | Reads of inline results are not limited in number | Any project key | Reproduced: 60 at once |
| [SEC-05](#sec-05) | Medium | Dripping uploads block uploads of every project | One organization key, or keys of 4 projects | Reproduced |
| [SEC-07](#sec-07) | Medium | An organization sets its own limits, some without a maximum | `org_admin` key | Reproduced |
| [SEC-06](#sec-06) | Low | Every wrong key costs a database transaction | Anyone, no key | Reproduced |
| [SEC-08](#sec-08) | Low | The sandbox lets the engine signal other processes | Compromised engine | Reproduced |
| [SEC-09](#sec-09) | Low | A crafted audit cursor panics the handler | Project admin key | Reproduced |
| [SEC-10](#sec-10) | Low | A worker can report too little compute time | Compromised engine | Code |
| [SEC-11](#sec-11) | Low | `require_sandbox` starts without Landlock | Needs another flaw | Code |
| [SEC-12](#sec-12) | Low | Workers reach the whole object store service | Compromised engine | Code |
| [SEC-13](#sec-13) | Low | The dependency check misses unsound crates | Needs another flaw | Tool output |

**Severity.** Critical: data of other tenants, or code execution outside the sandbox. High: one ordinary caller stops the service for everyone. Medium: needs several keys or a special role, or only part of the service is affected. Low: needs another flaw first, or harms only the caller.

The `[SEC-01]` in `deny.toml` is from an earlier review and has nothing to do with the IDs here.

## Reproduce

SEC-01 to SEC-09 have a test that states the wanted behaviour. It fails now and passes once the finding is fixed. The tests are ignored, so CI stays green; remove `#[ignore]` with the fix.

```sh
. .dev/env && docker compose -f compose.dev.yaml up -d --wait    # the bucket: see scripts/test.sh
cargo test -p aqs-cli -p aqs-worker --no-default-features --no-fail-fast \
    --test security_findings -- --ignored --nocapture --test-threads 1
```

Measured results: [`tool-output/reproductions.txt`](tool-output/reproductions.txt). They are from a debug build; memory of a release build can differ somewhat.

## High

### SEC-01
**Made-up HTTP methods fill the server's memory**

- **Location:** `crates/aqs-server/src/api/mod.rs:222`, used at `:253-256`, `observe`
- **Attack:** HTTP allows any word as a method. `observe` runs before the login, also for unknown routes, and uses the method as a metric label. Each new word creates a counter and a histogram that stay until a restart. A stranger sends requests with ever new methods until the server runs out of memory. Long before that, `/metrics` is too large to scrape, and alerts stop working.
- **Evidence:** 500 requests without a valid key, with methods of 4,000 characters, made 500 labels and a `/metrics` answer of 35 MB. The nginx image from `compose.https.yaml` passed such a method on, with a minimal configuration. It refused one that contained digits.
- **Cause:** a label with unlimited values from untrusted input.
- **Fix:** map the method to the known ones, and everything else to `OTHER`, for the labels, the log line and the span.

### SEC-02
**Arrow pages have no limit in bytes**

- **Location:** `crates/aqs-server/src/results.rs:190-199` `ResultSink::batch`; `:303` `page`; `:370` `arrow_stream`; `crates/aqs-server/src/api/queries.rs:486-495` `results`
- **Attack:** a result is cut into segments of 16 MB, but only between batches. One batch of 2,048 rows may have 256 MB (`stream.rs:50`). A page has a limit in rows, not in bytes, and its copy stays in memory until the client has read it. A tenant runs one query with wide rows and downloads the result several times, slowly.
- **Evidence:** a result of 13 KB in the store became an Arrow page of 195 MB. Eight slow readers of one project took the server from 74 MB to 2,029 MB. With rows of 120,000 characters and a limit of 2 GB, as in `compose.yaml:91`, the kernel killed the server at the seventh download.
- **Cause:** the gate for reads counts downloads and assumes 16 MB for each (`config.rs:64`).
- **Fix:** split batches by bytes before they are stored; end Arrow pages at a limit in bytes, as JSON pages do; refuse single rows above a limit. Results already stored need the page limit too. Also bound what all running queries may buffer together: each can hold a message of 256 MB.

### SEC-03
**One row can become a JSON answer of any size**

- **Location:** `crates/aqs-server/src/json.rs:60-66` `rows`; `crates/aqs-server/src/api/queries.rs:205-213` `json_page`; `:330` `respond`
- **Attack:** the limit of 4 MB for a page is checked only between rows, so the first row is always written whole. JSON writes a control character as six characters. One value made of them is enough, and `wait_ms` returns the page with the query itself.
- **Evidence:** a value of 40 MB gave an answer of 228 MB and a peak of 561 MB. A value of 160 MB took the server to its 2 GB limit with one request. The server survived that; two at the same time were not tried.
- **Cause:** no limit inside a row.
- **Fix:** estimate the size of a row before encoding it, and stop encoding at a hard limit. Answer with a clear error that suggests Arrow or a shorter value. `respond` already leaves out the page when there is an error.

### SEC-04
**Reads of inline results are not limited in number**

- **Location:** `crates/aqs-server/src/api/queries.rs:201` `json_page`, `:488` `results`; `crates/aqs-server/src/results.rs:165` `finish`
- **Attack:** a result is kept inline when it has up to 1 MB *compressed*. It can be 16 MB uncompressed. Reads of inline results skip the gate, so a tenant can open as many slow downloads as its request rate allows: 100 at once and 50 more each second.
- **Evidence:** 60 downloads of one project ran at once, where 8 is the limit for stored results. Memory went from 65 MB to 952 MB. At that rate about 130 reach 2 GB; that many were not tried.
- **Cause:** the exception for inline results assumes that they are small.
- **Fix:** decide with the uncompressed size, and let every read that is not small take a place.

## Medium

### SEC-05
**Dripping uploads block uploads of every project**

- **Location:** `crates/aqs-store/src/objects.rs:109` `put_stream`; `crates/aqs-server/src/api/datasets.rs:234` `upload`; `crates/aqs-server/src/config.rs:165-167`
- **Attack:** an upload ends only when nothing arrives for 30 seconds. One byte every 29 seconds keeps its place for years. 32 places serve all projects and 8 one project, so 4 projects are enough. An `org_admin` can create any number of projects. Places for downloads have the same problem (`api/queries.rs:494`).
- **Evidence:** four projects with 8 dripping uploads each. After more than 6 idle timeouts, a fifth project still got `429`.
- **Why Medium:** queries keep working.
- **Cause:** a limit for silence but none for slowness.
- **Fix:** require an average rate, for example 64 KB per second after the first 30 seconds, for uploads and for downloads that hold a place.

### SEC-07
**An organization sets its own limits, some without a maximum**

- **Location:** `crates/aqs-core/src/limits.rs:44-56` `validate`; `crates/aqs-server/src/api/admin.rs:306` `put_limits`
- **Attack:** with its `org_admin` key a customer sets `requests_per_second` and `request_burst` to 2 billion, which turns the rate limit off, and `max_result_bytes` to any number. It can also take the quotas off, and give its projects `weight` 1000 and `max_running` 1000, and so nearly all workers.
- **Evidence:** the largest possible values were accepted with `200`.
- **Why Medium:** it matters when one installation serves several organizations. If you run the only organization, it is Low.
- **Cause:** operator and customer share one role.
- **Fix:** maximum values in the server configuration that `put_limits` cannot pass. **Decision for you:** whether customers ever get the `org_admin` key. If so, quotas and weights need an operator-only way to set them.

## Low

### SEC-06
**Every wrong key costs a database transaction**

- **Location:** `crates/aqs-server/src/app.rs:176-188` `authenticate`; `crates/aqs-server/src/api/mod.rs:194` (rate limit only for project keys)
- **Attack:** a key that looks right but is unknown is looked up in PostgreSQL every time. A stranger competes with real requests for 20 connections. Organization keys have no rate limit either.
- **Evidence:** 1,000 wrong keys caused 1,262 transactions, background work included, and no `429`.
- **Why Low:** the lookup is short, and nginx allows 100 requests per second and address. Guessing a key of 256 bits is hopeless.
- **Fix:** limit the lookups of unknown keys at the same time, and the failures per address. Give organization keys a rate limit.

### SEC-08
**The sandbox lets the engine signal other processes**

- **Location:** `crates/aqs-worker/src/sandbox.rs:101-102` `limit_syscalls`
- **Attack:** `kill` and `tkill` are refused, but `tgkill`, `rt_sigqueueinfo` and `rt_tgsigqueueinfo` are not. A compromised engine can signal processes of the same user, such as the guard that enforces deadlines.
- **Evidence:** all three calls were allowed for another process.
- **Why Low:** in the container the guard is PID 1, which the kernel protects from signals it does not handle, and the worker is replaced.
- **Fix:** refuse the two `sigqueueinfo` calls. Allow `tgkill` only for the own process, since `abort` needs it.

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
- **Fix:** count the time that the server measured.

### SEC-11
**`require_sandbox` starts without Landlock**

- **Location:** `crates/aqs-worker/src/sandbox.rs:24-26` `confine`
- **Attack:** on a kernel without Landlock, one layer is missing. The setting says "require", but the worker only prints a line. An operator does not notice.
- **Evidence:** from the code. `docs/architecture.md:83` says "Landlock where available", so this is known but easy to miss.
- **Fix:** a metric or a warning at the server for workers without Landlock, and a setting that really requires it.

### SEC-12
**Workers reach the whole object store service**

- **Location:** `compose.yaml:52`; no `read_only` for `postgres` (`:18`) and `storage` (`:39`)
- **Attack:** the bundled store is in the workers' network. A compromised engine has no credentials, but reaches every port and function of the store that needs no login. RustFS had a critical flaw of that kind, [CVE-2025-68926](https://nvd.nist.gov/vuln/detail/CVE-2025-68926), fixed before 1.1.0. The AWS setup has a gateway that passes only signed reads; the bundled setup has not.
- **Evidence:** from the configuration.
- **Fix:** use the same gateway here. Make both containers read-only, with `tmpfs` where they write.

### SEC-13
**The dependency check misses unsound crates**

- **Location:** `deny.toml:4-8`; `Cargo.toml:23`
- **Problem:** `cargo deny check` passes, while `cargo audit` reports 12 warnings: 9 unsound functions in `heapless` 0.7.17, and `atomic-polyfill`, `chrono` and `chrono-tz` without a maintainer. `heapless` comes from a default feature of `postcard` that AQS does not use, and nothing calls it. The same comment in `deny.toml` says that `seccompiler` is archived, while `docs/architecture.md:105` says "Maintained".
- **Fix:** `default-features = false` for `postcard`; in a copy this removed `heapless`. Report unsound and unmaintained crates for all dependencies, with a written reason for each exception.

## Observations, not findings

- `x-request-id` from the client goes into the audit log, limited to 64 safe characters.
- Idempotency keys are shared by the keys of a project, so one key can learn that another has used a value.
- `deploy/postgres-roles.sh:5` passes passwords as arguments of `psql`, visible to processes in that container while it is set up.
- Row counts from Parquet files are summed without a check (`crates/aqs-store/src/datasets.rs`, `finish_version`). At worst a wrong number is shown. Not reproduced.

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
| Miri | `aqs-core`: 8 of 9 pass | The ninth compares clock times within 5 seconds and is too slow in Miri; no undefined behaviour. **`aqs-protocol` did not finish in time** |
| AddressSanitizer with leak check | 14 tests of `aqs-worker` pass, with 60 s of random SQL | DuckDB itself was not instrumented. ThreadSanitizer was not run, for the same reason |
| `scripts/fuzz.sh 20261231 180` | SQL (44,166 statements), messages and files pass | |
| Damaged keys and cursors | 800,000, none accepted, no panic | Test not kept |

Not done: `cargo-fuzz` (the repository's own fuzz tests cover the same inputs), image scans (they run nightly in CI), and the full Compose installation.

`clippy` ran with `--no-default-features`, as in CI: `--all-features` compiles DuckDB from source.
