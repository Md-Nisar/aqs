# Progress

All three phases finished on 1 January 2027. Start with [FINAL_SECURITY_REPORT.md](FINAL_SECURITY_REPORT.md).

| Phase | State | Output |
| --- | --- | --- |
| 1 Research | Done | [THREAT_LANDSCAPE.md](research/THREAT_LANDSCAPE.md) |
| 2 Audit and fixes | Done | [REPOSITORY_AUDIT.md](audit/REPOSITORY_AUDIT.md), [THREAT_MODEL.md](audit/THREAT_MODEL.md), [RISK_REGISTER.md](audit/RISK_REGISTER.md), [REMEDIATION_PLAN.md](audit/REMEDIATION_PLAN.md) |
| 3 Red team and blue team | Done, two rounds | [`tests/red_team.py`](tests/red_team.py), [before](evidence/red-team-before.md), [after](evidence/red-team-after.md) |
| Final report | Done | [FINAL_SECURITY_REPORT.md](FINAL_SECURITY_REPORT.md) |

## Findings

AUD-01 to AUD-16: all fixed and retested. Open risks: R-01 to R-14 in the [register](audit/RISK_REGISTER.md); none is a known way into another tenant's data.

## Test evidence

| Check | Result |
| --- | --- |
| `scripts/test.sh` | 141 passed, 0 failed, with `main` merged (`bcd5d64`); `security_findings.rs` again with `39bf96f` |
| `audit_findings.rs` | 14 passed; on the code before the fixes each failed |
| `security/tests/red_team.py`, release image | 107 held, 0 broken; original release image: 16 broken |
| `scripts/deployment_test.py`, `scripts/https_test.py`, `scripts/aws_test.py --local`, release image | Passed |
| `promtool`: rules and their unit tests | Passed |
| `cargo fmt`, `cargo clippy -D warnings`, `check-boundary.sh`, OpenAPI up to date | Passed |
| Migration `0007` on a database of version 6 with data | Passed, by hand |

Not run: a real AWS account, the soak, load and large-data tests, ARM64.

## Tests that depend on the speed of the machine

The first three are older than this work. The first two showed in the `coverage` job, which is slower than the others.

| Test | What happens | State |
| --- | --- | --- |
| `sec_05_downloads_that_are_not_read…` | It read one download to its end. If that client had been sent everything, the connection stayed open and the test waited for ever | Fixed in the test; the order that hung was reproduced and now passes |
| `sec_04_every_read_of_a_result…` | 60 readers at once wait for a database connection. After 3 s some get `503`, and the test allows only `200` and `429`. Reproduced with 15% of one CPU. In the release build, 200 readers at once get no `503` | Fixed on `main` (#51): 20 readers, as many as there are connections |
| `scripts/https_test.py`, new certificate files | After a reload, nginx answers some connections with the old certificate for a moment. The test went on after the first new one | Fixed in the test: it waits for 20 new ones in a row |
| `red_team.py`, attack on AUD-04 | The server refuses it so fast that the phase could end before the first query of the victim, which counted as broken | Fixed in the script: the attack goes on for 3 s |
| `red_team.py`, several steps | On a fast runner the key of the attacker reached its request limit, and an attack that got `429` was not tried | Fixed in the script: steps that are not about the limit wait as `Retry-After` says and try again |

## Next

1. The operator's four steps before the first outside customer: [REMEDIATION_PLAN.md](audit/REMEDIATION_PLAN.md#next).
2. Tell users of the API that lists now come in pages.
3. Run the long tests on GitHub (**Actions → long-tests**), since request bodies and lists changed.
