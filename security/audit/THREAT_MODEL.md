# Threat model (STRIDE)

Written on 1 January 2027 for the code after the fixes of [REPOSITORY_AUDIT.md](REPOSITORY_AUDIT.md). It goes by part and by STRIDE class. The [model of the earlier review](../../docs/security/THREAT_MODEL.md) goes by kind of attack and has line numbers; both are valid.

**The two places where an attacker starts with the most are the worker, which runs hostile SQL, and the one server that all tenants share.** The first is well contained. The second is the reason for most findings so far.

## Assets

| Asset | Loss would mean |
| --- | --- |
| A1 Customers' files and results | Breach of confidentiality towards customers |
| A2 Master key, store credentials, database password | All of A1, at once |
| A3 API keys, above all those of organizations | Data of one project; control of one organization |
| A4 Metadata, audit log, usage | Wrong access, wrong bills, no evidence |
| A5 The running service | Outage for every tenant |
| A6 Build and release | Code in every installation |

## Attackers

| | Starts with | Typical today |
| --- | --- | --- |
| T1 Stranger | Network access | Automated scanning within hours of a new flaw; cheap floods |
| T2 Tenant | A project key | Curious or malicious customer; an AI agent with a customer's key that goes wrong |
| T3 Key thief | A key from a laptop, log or repository | The most common way in, see [THREAT_LANDSCAPE.md](../research/THREAT_LANDSCAPE.md) |
| T4 Organization admin | An `org_admin` key | More than the agreed share |
| T5 Code in the engine | An exploited flaw in DuckDB | Flaws in parsers, found faster with AI |
| T6 Supplier | A crate, image, extension or action | Taken-over maintainer accounts |

The operator, the host and the database administrator are trusted.

## Data flow and trust boundaries

```mermaid
flowchart LR
    U["Client or its AI agent"] -->|"TB1 TLS, limits per address"| N["nginx"]
    N -->|"TB2 key, role, limits per project"| S["Server<br/>A2, never parses SQL"]
    S -->|"TB3 row-level security"| P[("PostgreSQL<br/>A4, digests of A3")]
    S -->|"credentials"| O[("Object store<br/>A1")]
    S <-->|"TB4 socket, bounded messages"| G["Guard"]
    G -->|"TB5 seccomp, Landlock, limits"| E["DuckDB<br/>hostile SQL and files"]
    E -->|"TB6 signed reads, 2 h"| W["Store gateway<br/>reads of one bucket"]
    W --> O
    M["Prometheus, operator"] -->|"internal network"| S
```

## STRIDE by part

State: **Held** was attacked without success, **Fixed** was broken and retested, **Accepted** is in the [risk register](RISK_REGISTER.md).

### TB1 and TB2: proxy and API

| | Threat | Control | State |
| --- | --- | --- | --- |
| S | Guessing or altering keys | 256 bits, digest compared in constant time, limits per address | Held |
| S | False client address in logs | nginx overwrites `X-Forwarded-For` | Held |
| S | A stolen key | Revocation at once, end dates, rotation | Fixed: AUD-11, AUD-12. R-01 |
| T | Request smuggling, method and path tricks | Strict parsers on both sides | Held |
| T | Extra fields change owner or role | Owner comes from the key only | Held |
| R | "It was not me" | Audit log of changes, access log with key and address | Fixed: AUD-08, AUD-10 |
| I | IDs of other projects | Same answer as for an ID that does not exist | Held |
| I | Details in errors | Own error texts, addresses removed | Held |
| D | Floods, slow or huge bodies, huge answers | Rate limits, places by size, deadlines | Fixed: AUD-01, AUD-03 to AUD-05, AUD-07, AUD-15 |
| E | A reader acts as administrator | `Caller::require` in each handler, tested for each operation | Held |

### TB3: PostgreSQL

| | Threat | Control | State |
| --- | --- | --- | --- |
| S | The server's password is stolen | Internal network; role without ownership | Held. R-06 |
| T | SQL injection | Bound values, checked at compile time | Held |
| T, R | Changing the audit log | No right to update or delete; a trigger refuses too | Held |
| I | A forgotten filter shows another project | Row-level security | Held |
| D | Connections or disk used up | Places for reports; text counts in the quota | Fixed: AUD-06, AUD-07. R-03 |
| E | Server role becomes owner | Refused at start if it bypasses row-level security | Held |

### TB4 and TB5: worker

| | Threat | Control | State |
| --- | --- | --- | --- |
| S | A false worker connects | Socket reachable for the worker's group only; version check | Held |
| T | A lying worker | Bounded, validated messages; the server measures time | Held |
| R | Refused SQL leaves no trace | `query.policy` in the audit log | Held |
| I | Files, settings, environment, other tenants' data | Allowlist of functions, exact file list, one project per process | Held |
| D | Endless queries, memory, disk | Deadline, kill, limits of container and spill | Held |
| D | Result descriptions of any size | 1 MB for columns | Fixed: AUD-04 |
| E | From DuckDB into the host | seccomp, Landlock, no capabilities, read-only, internal network | Held for known ways. R-02 |

### TB6: object store

| | Threat | Control | State |
| --- | --- | --- | --- |
| S, E | A worker uses more than its files | Addresses signed for one object, `GET` only; gateway passes reads of one bucket | Held |
| T | Overwriting files of a version | Names are random and never used twice | Held |
| I | An address outlives a revoked grant | 2 hours at most, inside the worker only | Accepted: R-05 |
| D | Objects that nobody deletes | Deletion is planned before the write | Held |

### Build, release, operation

| | Threat | Control | State |
| --- | --- | --- | --- |
| S, T | Replaced crates, images, actions | Lock file, digests, commits; DuckDB extension by checksum | Held. R-08 |
| R | Logs are lost with a container | 250 MB for each container; shipping is up to the operator | Fixed: AUD-14. R-04 |
| D | An attack goes unnoticed | Alerts with tests, runbook | Fixed: AUD-09, AUD-16 |
| I | Secrets in `.env` | File for its owner only, ignored by git | Accepted: R-06 |

## Attack trees

**Read another tenant's data.** Every path is blocked at more than one place, except a stolen key:

1. Through the API: find an ID **and** pass the project filter **and** row-level security.
2. Through SQL: pass the function allowlist **and** `allowed_paths` **and** hold a signed address of a foreign file.
3. Through the engine: exploit DuckDB **and** leave seccomp and Landlock **and** the container. The gateway still needs a signature.
4. With a stolen key: nothing more is needed. So detection and quick revocation matter most.

**Stop the service for everyone.** One server means each shared resource needs its own limit:

| Resource | Limit |
| --- | --- |
| Memory: bodies, answers, results, restart | Places by size, since SEC-02 to SEC-05 and AUD-01 to AUD-05 |
| Database connections | Places for reports, AUD-07 |
| Disk of the database | Quota (off by default), AUD-06 |
| Disk of the host | Log limits, AUD-14 |
| Workers | Fair shares by time |

## AI

AQS has no model, prompt or agent, so the OWASP lists for LLM and agentic applications do not apply to its code. Two things remain:

| Threat | Effect here |
| --- | --- |
| A customer's AI agent uses AQS as a tool and is misled by text in the data (prompt injection) | AQS returns data as data and cannot know. The damage ends at the key: give agents a `reader` key with few grants and an end. SQL cannot write or reach the network, so a result cannot be sent elsewhere through AQS |
| Attackers use AI to find flaws and adapt faster | Less time between an advisory and an attack: nightly scans, alerts, and limits that need no signature of a known attack |
