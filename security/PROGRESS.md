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
| `scripts/test.sh` | 138 passed, 0 failed |
| `audit_findings.rs` | 14 passed; on the code before the fixes each failed |
| `security/tests/red_team.py`, release image | 105 held, 0 broken; original release image: 16 broken |
| `scripts/deployment_test.py`, `scripts/https_test.py`, `scripts/aws_test.py --local`, release image | Passed |
| `promtool`: rules and their unit tests | Passed |
| `cargo fmt`, `cargo clippy -D warnings`, `check-boundary.sh`, OpenAPI up to date | Passed |
| Migration `0007` on a database of version 6 with data | Passed, by hand |

Not run: a real AWS account, the soak, load and large-data tests, ARM64, the changed CI workflow on GitHub.

## Next

1. The operator's four steps before the first outside customer: [REMEDIATION_PLAN.md](audit/REMEDIATION_PLAN.md#next).
2. Tell users of the API that lists now come in pages.
3. Run the long tests on GitHub (**Actions → long-tests**), since request bodies and lists changed.
