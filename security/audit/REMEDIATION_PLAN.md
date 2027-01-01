# Remediation plan

## Done on 1 January 2027

Each fix has a test that failed before it, except where noted in [REPOSITORY_AUDIT.md](REPOSITORY_AUDIT.md). Order: what stops the service first, then what hides attacks.

| Step | Findings | Changed | Visible to users |
| --- | --- | --- | --- |
| 1 | AUD-01, AUD-02 | `aqs-store/src/queries.rs`, `scheduler.rs` | No |
| 2 | AUD-03 | `api/mod.rs` `Body` | Bodies that take longer than 15 s and a second more for each 64 KB are refused |
| 3 | AUD-04 | `scheduler.rs`, `results.rs`, `housekeeping.rs`, `api/queries.rs` | More than 1 MB of columns gives `RESULT_TOO_LARGE` |
| 4 | AUD-05 | `api/datasets.rs`, `api/admin.rs` | **Lists end after 1,000 entries, versions after 100; follow `next`** |
| 5 | AUD-06 | Migration `0007`, `quotas.rs`, `app.rs` | `stored_bytes.sql` in `/v1/quotas`; text counts |
| 6 | AUD-07 | `api/admin.rs` | One report at a time for a project |
| 7 | AUD-08, AUD-09, AUD-14 | `api/mod.rs`, `deploy/alerts.yml`, `compose.yaml` | Logs have more fields; `aqs_rate_limited_total` has the label `who` |
| 8 | AUD-15, AUD-16 | `app.rs`, `lib.rs` | No |
| 9 | AUD-10 to AUD-13 | `api/`, `identity.rs`, `aqs org-key` | `expires_in_secs`, `expires_at`, organization audit log |

**To deploy:** back up, build, `docker compose up -d`. Migration `0007` adds two columns and two indexes and fills in the size of stored texts. Going back needs the backup, because the older server refuses a newer schema.

**Check after the upgrade:** projects near their storage quota now also count their SQL text and may reach it.

## Next

| When | What | Risk |
| --- | --- | --- |
| Before the first outside customer | Set the quotas of the installation | R-03 |
| | Connect Prometheus to a person, ship logs off the host | R-04 |
| | Give every new key an end; replace `bootstrap` keys that were shared | R-01 |
| | Protection against floods at the provider | R-09 |
| Within 3 months | Secret manager, or the narrow AWS key | R-06 |
| | SBOM and signed images in the release | R-08 |
| | Purge error messages with the SQL text; period for the audit log | R-10, R-11 |
| Before open sign-up | gVisor or microVMs for workers, external penetration test | R-02 |
| All the time | Update image digests and crates when the nightly scan reports them | R-07, R-12 |
