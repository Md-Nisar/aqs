# Final security report

AQS, 1 January 2027. Audited: commit `1aa87d6`. Fixed and tested: branch `claude/amazing-feynman-4yns2n`.

1. [Executive assessment](#1-executive-assessment)
2. [Architecture and threat model](#2-architecture-and-threat-model)
3. [Vulnerabilities](#3-vulnerabilities)
4. [Red team results](#4-red-team-results)
5. [Blue team results](#5-blue-team-results)
6. [Fixes](#6-fixes)
7. [Regression tests](#7-regression-tests)
8. [Remaining risks](#8-remaining-risks)
9. [Security posture](#9-security-posture)
10. [Next steps](#10-next-steps)

## 1. Executive assessment

**No way was found into another customer's data. But one customer could stop the service for all others, and the operator would not have seen an attack coming. Both are fixed and retested.**

- **16 findings:** 3 high, 9 medium, 3 low, 1 for information. All are fixed. 15 were in the audited code; one came with the first version of a fix and was found before release.
- **The worst one:** with 24 ordinary requests, one customer took the original release build to between 1.8 and 2.1 GB of memory, at a limit of 2 GB. Now the same attack stays below 200 MB.
- **Detection was nearly missing:** the access log did not say who sent a request, and there were no alerts for guessed keys, probing or floods. All six new ones fire during the simulated attack, and no other alert does.
- **Ready for:** customers you know, once the operator has set quotas, connected the alerts and shipped the logs elsewhere.
- **Not ready for:** open sign-up. That needs stronger isolation of workers and an external penetration test.

## 2. Architecture and threat model

A trusted server handles keys, rights and limits. Sandboxed workers run customers' SQL in DuckDB, without secrets and without a route to the database or the internet. Data is in PostgreSQL and an S3 store. There is no web frontend, and **there are no AI or LLM parts**, so prompt injection and misuse of AI tools do not apply to the code itself.

The full [threat model](audit/THREAT_MODEL.md) goes through six trust boundaries with STRIDE. [Current threats](research/THREAT_LANDSCAPE.md) were researched first: stolen keys, supply chain, and less time between a published flaw and its use.

## 3. Vulnerabilities

Details, evidence and attack scenarios: [REPOSITORY_AUDIT.md](audit/REPOSITORY_AUDIT.md).

| ID | Severity | Finding |
| --- | --- | --- |
| AUD-01 | High | The list of queries loads the SQL of each one |
| AUD-03 | High | Unfinished JSON bodies pile up without an end |
| AUD-04 | High | The columns of a result can have any size |
| AUD-02 | Medium | A restart loads the SQL of all waiting queries |
| AUD-05 | Medium | Lists without pages |
| AUD-06 | Medium | SQL text does not count against the storage quota |
| AUD-07 | Medium | Reports take all database connections |
| AUD-08 | Medium | The access log does not say who made a request |
| AUD-09 | Medium | No alert for guessing, probing or flooding |
| AUD-11 | Medium | A leaked organization key cannot be revoked |
| AUD-15 | Medium | A few projects block the requests of all others. Came with the first fix of AUD-03 |
| AUD-16 | Medium | The first wave of an attack raises no alert |
| AUD-10 | Low | A deletion is not audited; nobody can read the organization's audit log |
| AUD-12 | Low | Keys cannot have an end |
| AUD-14 | Low | Container logs grow until the disk is full |
| AUD-13 | Info | No Content-Security-Policy |

Scanners (`cargo audit`, Trivy, gitleaks, Semgrep) found none of these. What they reported was checked one by one; nothing that a request can reach is left.

## 4. Red team results

[`red_team.py`](tests/red_team.py) runs the shipped Compose files with HTTPS on a private network, with a victim and an attacker in different organizations. The victim keeps working during the exhaustion attacks.

| Attack | Result after the fixes |
| --- | --- |
| Other projects' data by ID, name or SQL; 500 guessed IDs | Held. Same answer as for things that do not exist |
| Higher rights: roles, extra fields, unusual paths and headers | Held |
| Login: altered, guessed, revoked, ended and replaced keys; timing | Held |
| Injection: 104 requests into the API, 48 SQL statements, SQL in parameters | Held |
| SSRF from SQL and from the network of a worker | Held. Only the store gateway is reachable, and it refuses what is not signed |
| Uploads: false names and formats, gzip bomb | Held |
| XSS, CSRF, CORS | Held. JSON only, no cookies |
| Request smuggling, old TLS, plain HTTP | Held |
| Business logic: limits, quotas and races, cursors, reused names | Held |
| Rate limits with false addresses and several keys | Held |
| Exhaustion: 9 kinds, among them endless bodies, slow readers, heavy SQL | Held. No request of the victim failed |
| Database password of the server stolen | Held. Cannot change history or see rows without naming a project |

| Release build | Original | Fixed |
| --- | --- | --- |
| Checks that held | 87 of 103 | 105 of 105 |
| Server memory during 24 lists of 80 long queries | 1,810 and 2,066 MB | 178 and 190 MB |
| Slow requests still open after the attack | 300 of 300 | 0 |

The original has fewer checks because two steps end early without the new functions. Its run used the new Compose and alert files, so the missing log limits do not show there. Several of its 16 broken checks have the same cause. Full lists: [before](evidence/red-team-before.md), [after](evidence/red-team-after.md).

**What the victim did notice:** with both workers busy with the attacker's heavy queries, one of its queries waited 4 seconds. That is missing capacity, not a flaw; the default is 4 workers.

## 5. Blue team results

| Question | Original | Now |
| --- | --- | --- |
| Do alerts fire? | 1 of 6, and only with the new rules | 6 of 6, none without a cause |
| Who was it? | Neither address nor key in the access log | Address, key, project, organization. False addresses do not get in |
| Refused SQL in the audit log | Yes | Yes |
| Secrets, customer data or SQL in any log | None | None |

| Drill | Result |
| --- | --- |
| Revoke a leaked project key | Refused at once. **A query that runs already goes on** until it is cancelled |
| Replace a leaked organization key | Refused within about 10 s. Before, only SQL by hand could do it |
| Stop all workers after a suspected escape | The API stays up; waiting queries run after the restart |
| New master key | Keys and data work; old SQL text is unreadable, as documented |

**Blind spots that remain:** alerts reach nobody until the operator connects them. Requests that nginx refuses are only in its own log. A stolen key that reads slowly and within its rights looks like its owner.

## 6. Fixes

[REMEDIATION_PLAN.md](audit/REMEDIATION_PLAN.md) has files and deployment. What others will notice:

- **Lists end after 1,000 entries, versions after 100.** Clients with longer lists must follow `next`.
- Results with more than 1 MB of column names and types fail with `RESULT_TOO_LARGE`.
- SQL text counts against the storage quota.
- New: `expires_in_secs` for keys, `aqs org-key`, the audit log for organization keys.
- **Migration `0007` runs at the upgrade. Going back needs the backup.**

## 7. Regression tests

| Test | Covers | In CI |
| --- | --- | --- |
| [`audit_findings.rs`](../crates/aqs-cli/tests/audit_findings.rs) | AUD-01 to AUD-08, AUD-10 to AUD-13, AUD-15, AUD-16 | Each commit |
| [`red_team.py`](tests/red_team.py) | 105 attacks, alerts and drills against the image, about 3 minutes | Each commit |
| [`alerts_test.yml`](../deploy/alerts_test.yml) | AUD-09: each alert fires, and stays quiet in normal use | Each commit |
| `isolation.rs` | Who may call each of the 33 operations | Each commit |

```sh
scripts/test.sh                                   # 138 tests, needs Docker
docker build -t aqs:local . && python3 security/tests/red_team.py
```

All passed here. On GitHub, the jobs `test`, `supply-chain` and `image` passed for commit `6aa4882`, with the red team at 105 held and 0 broken. The `coverage` job of that run was stopped by its time limit, because of a race in an older test: [PROGRESS.md](PROGRESS.md#tests-that-depend-on-the-speed-of-the-machine). Measurements: [audit-findings.txt](evidence/audit-findings.txt).

## 8. Remaining risks

The most important of 14 in the [risk register](audit/RISK_REGISTER.md):

| Risk | What limits it |
| --- | --- |
| R-03 Quotas are off by default: one project can fill the disk | One setting for the installation |
| R-04 Alerts and logs stay on the host | Rules and runbook are ready |
| R-01 A stolen key works until it is revoked | End dates, quick revocation, logs |
| R-09 One server: a large flood or a lost host stops everything | Limits for each address |
| R-02 A flaw in DuckDB together with one in the kernel | Several layers; no secrets in workers |

## 9. Security posture

A judgement by area, in the order of the NIST Cybersecurity Framework:

| Area | Before | Now | Why |
| --- | --- | --- | --- |
| Govern | Fair | Fair | Risks are written down; owners and periods for data are not decided |
| Identify | Good | Good | Inventory, threat model, nightly scans |
| Protect: separation of tenants | Good | Good | Several independent layers, attacked twice |
| Protect: availability | Weak | Fair | Each shared resource has a limit; still one server, quotas off |
| Detect | Weak | Fair | Works in the test; the operator must connect it |
| Respond | Fair | Good | Runbook and drills, organization keys |
| Recover | Good | Good | Backup and restore tested |

**Limits of this work:** one day, one reviewer who also wrote the fixes, and who works with AI. It does not replace an external penetration test. DuckDB, PostgreSQL, nginx, RustFS and the kernel were not audited. A real AWS account, ARM64 and long-running load were not tested.

## 10. Next steps

1. **Before the first outside customer:** set `AQS_MAX_LIMITS__MAX_STORED_BYTES` and `__MAX_COMPUTE_MS_PER_MONTH`; connect Prometheus to a person; ship logs off the host; give keys an end.
2. **With this release:** tell users of the API about pages, back up, upgrade, run the long tests on GitHub.
3. **Within 3 months:** a secret manager, signed images and an SBOM, periods for the audit log and error messages.
4. **Before open sign-up:** gVisor or microVMs for workers and an external penetration test.
