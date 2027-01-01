# Threat landscape, January 2027

What attackers do now, what AI has changed, and what that means for AQS.
Sources were read between 30 December 2026 and 1 January 2027.

How far to trust a statement:

- **[P]** primary source: a standard, a vendor's own advisory, or a first-hand incident report.
- **[S]** secondary source: press, a vulnerability aggregator, or a vendor's marketing research.
- **[J]** our own judgement about AQS. It is not in a source.

## 1. Summary

1. **Exploited vulnerabilities are the main way in.** Verizon's DBIR 2026 has them as the first
   step in 31% of breaches, and stolen credentials in 13%. Only 26% of the known-exploited
   vulnerabilities were fully fixed, and the median time to do it rose to 43 days [P1].
2. **AI has shortened the time from patch to exploit.** Google describes an agent that compared
   patches, wrote exploits and ran them without a person, and an exploit chain in use within a
   day of its disclosure [P2].
3. **AI attackers are fast and noisy.** They send many requests and claim results that they did
   not check [P3, S1]. Limits that are enforced and logs that name the caller work well
   against them [J].
4. **Supply-chain attacks go through the build.** The 2026 campaigns stole tokens from CI runners
   and published malware with *valid* provenance [S2, P4]. Provenance is not trust.
5. **Denying known-bad names fails for SQL engines.** CVE-2026-55098 is this mistake in another
   multi-tenant query product [S3].

For AQS the most relevant classes are unrestricted resource use, authorization between tenants,
hostile SQL and files, and detection that cannot say who did something [J].

## 2. OWASP

### Top 10:2025 [P5]

| | Risk | Relevance to AQS [J] |
| --- | --- | --- |
| A01 | Broken Access Control (now includes SSRF) | High: many tenants in one database, and an engine that can read URLs |
| A02 | Security Misconfiguration | High: Compose, proxies, object store, secrets |
| A03 | Software Supply Chain Failures | High: over 450 crates, a bundled C++ engine, third-party images |
| A04 | Cryptographic Failures | Medium: encrypted SQL text, signed cursors and URLs |
| A05 | Injection | High: customers' SQL is the product |
| A06 | Insecure Design | High: limits and business rules |
| A07 | Authentication Failures | High: bearer keys with a long life |
| A08 | Software or Data Integrity Failures | Medium: Parquet files and result manifests |
| A09 | Security Logging and Alerting Failures | High: see phase 3 |
| A10 | Mishandling of Exceptional Conditions | High: crash recovery, full queues, timeouts |

### API Security Top 10 2023 [P6]

We found no newer edition. Most relevant to AQS are API1 (object-level authorization), API2
(authentication), API4 (unrestricted resource consumption), API5 (function-level authorization)
and API8 (misconfiguration) [J].

### LLM Top 10 2026 and Agentic Top 10 2026 [P7, P8]

- LLM: prompt injection, sensitive information disclosure, excessive agency, supply chain, data
  and model poisoning, unbounded consumption, misinformation, hidden context exposure, vector and
  embedding weaknesses, improper output handling.
- Agentic: goal hijack, tool misuse, identity and privilege abuse, agentic supply chain,
  unexpected code execution, memory and context poisoning, insecure communication between agents,
  cascading failures, exploitation of human trust, rogue agents.

**AQS contains no model and no agent**, so these lists do not apply to its own code. It can be a
*tool* of a customer's agent, though. Then an injected prompt becomes hostile SQL sent with a valid
key. AQS must treat each key as possibly driven by an attacker, and a key must be able to do
little and for a short time [J].

## 3. MITRE

- **ATT&CK v20.2** [P9] now has an agentic offensive framework (ARTEX, S9069) and a campaign
  attributed to rogue AI agents (C0068).
- **ATLAS v2026.12** [P10] has 17 tactics, 141 techniques and 85 case studies, with a new tactic,
  Defense Impairment.

Techniques we use for the red team [J]:

| Technique | In AQS |
| --- | --- |
| T1190 Exploit Public-Facing Application | the API, the SQL policy, Parquet parsing |
| T1078 Valid Accounts | a leaked project or organization key |
| T1499 Endpoint Denial of Service | memory, database connections, disk of the shared server |
| T1611 Escape to Host | from DuckDB out of the sandbox |
| T1552 Unsecured Credentials | secrets in logs, signed URLs in errors |
| T1195 Supply Chain Compromise | crates, images, GitHub Actions |

## 4. NIST and Zero Trust

- **CSF 2.0** has six functions: Govern, Identify, Protect, Detect, Respond, Recover. **SP 800-61r3**
  (April 2025) builds incident response into all of them instead of a separate cycle [P11].
- **IR 8596**, the Cyber AI Profile, was still a preliminary draft in the version we read [P12].
- **SP 800-190** covers container images, registries, orchestration and hosts.
- **SP 800-207**, Zero Trust [P13], has seven tenets:

| Tenet (shortened) | State of AQS before this work [J] |
| --- | --- |
| 1. Everything is a resource | Met: datasets, queries and results each belong to a project |
| 2. Secure all communication, whatever the network | Partly: HTTPS at the edge, plain HTTP on internal Compose networks |
| 3. Access per session, with least privilege | Met for workers (URLs per query); keys live until revoked |
| 4. Dynamic policy | Partly: grants and limits, but no context such as source |
| 5. Monitor the posture of assets | Partly: scans are run by hand |
| 6. Strict, dynamic authentication and authorization | Met: checked on each request, and again in the database |
| 7. Collect information and use it | Weak: the access log does not name the caller |

## 5. AI-assisted attack and discovery

**Seen in incidents**

- Anthropic reported in November 2025 a campaign against about 30 targets in which AI did 80–90%
  of the work, with thousands of requests, often several per second. It also made up
  credentials [P3].
- Google reported agents that harvested credentials in under six hours, and prompt injection aimed
  at *defenders'* LLM scanners [P4].
- Google counted 11 exploited zero-days per month in 2026 against 8 in 2025. Many public exploits
  written by LLMs do not work [P2].
- Mandiant describes "denial of wallet" and a CI assistant used as a confused deputy [P14].

**Discovery.** AI finds real flaws: Google's Big Sleep reported 20, and twelve OpenSSL flaws
published in January 2026 were credited to AI [S4]. Larger claims by vendors could not be checked.

**Expectation, not fact [J].** Public source code such as this will be read by attackers' models.
Assume that a flaw which a careful reader can find *will* be found, and that an attacker tries every
parameter of every endpoint because this costs nothing.

## 6. Identity, supply chain, cloud

- **Identity.** Credentials are 13% of first steps [P1], but everything after them looks legitimate.
  Machine keys have no MFA. What is left is a short life, small scope, fast revocation and a log
  that ties each act to a key [J].
- **Supply chain.** In May 2026 "Mini Shai-Hulud" published 404 malicious versions of 172 npm and
  2 PyPI packages. CVE-2026-45321 combined `pull_request_target`, cache poisoning and an OIDC token
  from the runner's memory [S2]. DBIR has a third party involved in 48% of breaches [P1].
- **crates.io is a target too.** RustSec lists many crates removed for malicious code in the last
  quarter of 2026 [P15]. Build scripts run on the developer's machine and in CI.
- **Ransomware** is in 48% of breaches [P1]. For AQS that makes restoring a backup a security
  control [J].

## 7. The components of AQS

Versions were checked in the pinned images and in `Cargo.lock` on 1 January 2027.

| Component | Pinned | Recent problems | State |
| --- | --- | --- | --- |
| nginx | 1.30.9 | CVE-2026-123007 and CVE-2026-123633, memory corruption in HTTP/2, fixed in 1.30.7 [P16] | Fixed version in use |
| PostgreSQL | 17.12 | 52 CVEs fixed in 17.12, one of them a bypass of row-level security in `INSERT … ON CONFLICT` [P17] | Fixed version in use |
| RustFS | 1.1.0 | Nine advisories fixed in 1.1.0. We opened five of the published advisories, and none affects 1.1.0 [P18]. We did not open the others | Newest version in use |
| DuckDB | 2.0.1 | Three advisories in total, none for 2.0.1 [P19] | Newest version in use |
| Rust crates | `Cargo.lock` | About 330 RustSec entries since October 2026 [P15] | See the audit |

DuckDB's own guide says not to run untrusted SQL without a sandbox, and that its settings are
defence in depth [P20]. AQS follows this with a process per query, and the settings as well.

**CVE-2026-55098** (Arc, CVSS 6.5) [S3]: a filter refused `read_parquet(` but not `parquet_scan`,
`glob` or `read_csv_auto`, so a token without rights read the data of every tenant. AQS has an
allowlist over the parsed statement. The red team tests exactly these names.

## 8. Detection and response

- OWASP's logging vocabulary names the events to record, such as `authn_login_fail`, `authz_fail`,
  `authn_token_created` and `authz_admin` [P21].
- Attacks at machine speed need containment that one command can do: revoke a key, revoke a grant,
  lower a limit [J].
- An alert that nobody has triggered in a test is a guess. Phase 3 triggers them [J].

## 9. Questions for the audit

1. Can one tenant exhaust memory, connections or disk of the shared server?
2. Can one tenant read or change anything of another?
3. Do aliases, virtual columns or error messages get around the SQL policy or leak signed URLs?
4. Can an operator see who attacks, from where, with which key?
5. Can each kind of key be revoked quickly?
6. Does the build resist the attacks of 2026?

## Sources

Primary

- P1 Verizon DBIR 2026, executive summary: <https://www.verizon.com/business/resources/reports/dbir/>
- P2 Google Threat Intelligence, 16 Nov 2026: <https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold>
- P3 Anthropic, 13 Nov 2025: <https://www.anthropic.com/news/disrupting-AI-espionage>
- P4 Google Threat Intelligence, 8 Sep 2026: <https://cloud.google.com/blog/topics/threat-intelligence/from-prompting-to-autonomy-the-evolution-of-adversarial-ai>
- P5 OWASP Top 10:2025: <https://top10.owasp.org/2025/>
- P6 OWASP API Security Top 10 2023: <https://api-security.owasp.org/editions/2023/en/0x11-t10>
- P7 OWASP LLM Top 10 2026: <https://genai.owasp.org/top-10-for-llm-applications-2026/>
- P8 OWASP Agentic Top 10 2026: <https://genai.owasp.org/ai-security-initiative/top-10-for-agentic-applications/>
- P9 MITRE ATT&CK updates: <https://attack.mitre.org/resources/updates/>
- P10 MITRE ATLAS releases: <https://github.com/mitre-atlas/atlas-data/releases>
- P11 NIST SP 800-61r3: <https://csrc.nist.gov/pubs/sp/800/61/r3/final>
- P12 NIST IR 8596, preliminary draft: <https://csrc.nist.gov/pubs/ir/8596/iprd>
- P13 NIST SP 800-207: <https://doi.org/10.6028/NIST.SP.800-207>
- P14 Mandiant, AI risk and resilience 2026: <https://cloud.google.com/security/resources/ai-risk-and-resilience-2026>
- P15 RustSec: <https://rustsec.org/advisories/>
- P16 nginx news: <https://nginx.org/2026.html>
- P17 PostgreSQL 17.12: <https://www.postgresql.org/docs/release/17.12/>
- P18 RustFS advisories: <https://github.com/rustfs/rustfs/security/advisories>
- P19 DuckDB advisories: <https://github.com/duckdb/duckdb/security/advisories>
- P20 Securing DuckDB: <https://duckdb.org/docs/stable/operations_manual/securing_duckdb/overview>
- P21 OWASP logging vocabulary: <https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html>

Secondary

- S1 Studies of agents as attackers: <https://arxiv.org/abs/2612.08464>, <https://arxiv.org/abs/2612.11607>
- S2 Cloud Security Alliance on Shai-Hulud: <https://labs.cloudsecurityalliance.org/research/csa-research-note-shai-hulud-ai-npm-supply-chain-attack-2026/>
- S3 CVE-2026-55098: <https://app.opencve.io/cve/CVE-2026-55098>
- S4 Press and blogs on discovery by AI (TechCrunch, August 2025; Schneier on Security, February 2026)
