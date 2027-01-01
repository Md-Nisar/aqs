# Risk register

As of 1 January 2027, after the fixes. Likelihood and impact from 1 to 5; the rating is their product. The ratings are judgements, not measurements.

## Open

| ID | Risk | L | I | Rating | What limits it now | What to do | Owner |
| --- | --- | --- | --- | --- | --- | --- | --- |
| R-01 | A stolen project key reads that project's data until it is revoked | 4 | 3 | **12** | TLS only, end dates, revocation at once, log of each request | Set `expires_in_secs` for all new keys; later limits by address for each key | Product |
| R-02 | A flaw in DuckDB and one in the Linux kernel together lead out of the container | 2 | 5 | **10** | seccomp, Landlock, no capabilities, internal network, no secrets in workers | gVisor or microVMs and an external penetration test before open sign-up; kernel updates | Platform |
| R-03 | Quotas are off by default, so one project can fill the disk | 3 | 4 | **12** | Rate limits; quotas exist for each project and the installation | Set `AQS_MAX_LIMITS__MAX_STORED_BYTES` and `…MAX_COMPUTE_MS_PER_MONTH` before the first outside customer | Operations |
| R-04 | Alerts and logs stay on the host unless the operator connects them | 3 | 4 | **12** | Rules, tests and runbook are ready | Run Prometheus with an alert receiver; ship logs to another machine | Operations |
| R-05 | After a grant is revoked, a running query finishes and stored results stay readable for 24 hours by the key that made them | 2 | 2 | 4 | Signed addresses never leave the worker | Delete the queries of the key, or revoke it | Product |
| R-06 | Whoever reads `.env` on the host has every secret; the store has one key for everything | 2 | 5 | **10** | File mode 600; internal networks | A secret manager; with AWS the narrow key in `docs/operations.md` | Operations |
| R-07 | Known flaws in packages of the nginx and PostgreSQL images | 2 | 2 | 4 | Not reachable by requests; nightly scan | Update the digests when new images appear | Platform |
| R-08 | A taken-over crate runs code during the build | 2 | 5 | **10** | Lock file, checksums, nightly advisories, few dependencies | Sign releases, write an SBOM, build without network | Platform |
| R-09 | One server: a flood that fills its network, or a lost host, stops everything | 3 | 4 | **12** | Limits for each address at the proxy | DDoS protection by the provider; agree on downtime | Operations |
| R-10 | Error messages of queries can contain values from the data and stay after the result has expired | 3 | 2 | 6 | Only the key's owner and the project's administrators see them | Delete them together with the SQL text | Product |
| R-11 | Audit log, usage and query records are never deleted automatically | 3 | 2 | 6 | Written procedure for old partitions | Decide on a period; automate it | Product |
| R-12 | `chrono` and `chrono-tz` are no longer maintained | 2 | 2 | 4 | No known flaw; nightly check | Replace them when `arrow` and `duckdb` do | Platform |
| R-13 | A revoked key's running queries continue until they end or are cancelled | 3 | 1 | 3 | They end at their time limit; nobody can read the result with that key | Cancel them, see the runbook | Operations |
| R-14 | One organization with many projects can take all places for uploads, large reads or reports for a while: 4 projects are enough | 2 | 3 | 6 | Deadlines and minimum speeds end each one; others get `429` and can retry | Places for each organization | Product |

## Closed by this audit

| Finding | L | I | Before | After | Proof |
| --- | --- | --- | --- | --- | --- |
| AUD-01 | 4 | 5 | 20 | 4 | `aud_01…` |
| AUD-02 | 3 | 5 | 15 | 3 | `aud_02…` |
| AUD-03 | 4 | 5 | 20 | 4 | `aud_03…`, red team |
| AUD-04 | 4 | 5 | 20 | 4 | `aud_04…`, red team |
| AUD-05 | 3 | 4 | 12 | 3 | `aud_05…` |
| AUD-06 | 3 | 4 | 12 | 3 with a quota, else R-03 | `aud_06…` |
| AUD-07 | 4 | 3 | 12 | 3 | `aud_07…`, red team |
| AUD-08 | 4 | 3 | 12 | 3 | `aud_08…`, red team |
| AUD-09 | 4 | 3 | 12 | 3, or R-04 if nobody receives alerts | `alerts_test.yml`, red team |
| AUD-10 | 2 | 2 | 4 | 1 | `aud_10…` |
| AUD-11 | 2 | 5 | 10 | 3 | `aud_11…`, red team |
| AUD-12 | 3 | 3 | 9 | 3 | `aud_12…` |
| AUD-13 | 1 | 1 | 1 | 1 | `aud_13…` |
| AUD-14 | 3 | 4 | 12 | 2 | Red team |
| AUD-15 | 3 | 4 | 12 | 3 | `aud_15…` |
| AUD-16 | 4 | 3 | 12 | 3 | `aud_16…`, red team |
