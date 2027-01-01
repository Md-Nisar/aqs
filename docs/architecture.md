# Architecture and decisions

## Overview

```mermaid
flowchart TD
    C["Client with API key"] -->|HTTPS| P["HTTPS proxy<br/>encryption, limits per address"]
    P --> S["AQS server<br/>access, limits, queue, results"]
    S <--> DB[("PostgreSQL<br/>keys, datasets, queries, audit log")]
    S <-->|"data files, large results"| O[("Object storage<br/>S3 or built-in")]
    S <-->|local socket| W["Workers<br/>sandboxed DuckDB"]
    O -->|"read-only, temporary links"| W
```

## The boundary

The server is trusted; SQL is not. Everything that touches customer SQL or customer files happens in a worker process that can be lost at any time. Only `aqs-worker` links DuckDB, and `scripts/check-boundary.sh` fails the build if that changes.

| Crate | Holds |
| --- | --- |
| `aqs-core` | Errors, limits, state machine |
| `aqs-protocol` | Messages between server and worker |
| `aqs-store` | PostgreSQL and object storage |
| `aqs-server` | API, scheduler, worker pool, results |
| `aqs-worker` | Guard, sandbox, DuckDB, SQL policy |
| `aqs-cli` | The `aqs` binary |

## Life of a query

```mermaid
flowchart TD
    A["Client sends SQL"] --> B{"Key valid and<br/>within limits?"}
    B -->|No| X["Error 401 or 429"]
    B -->|Yes| C["Fair queue<br/>projects share worker time"]
    C --> D["Look up the datasets this key may read"]
    D --> E{"Worker already set up for<br/>this project and data?"}
    E -->|Yes| F["Reuse it"]
    E -->|No| G["Start a fresh DuckDB process<br/>about 0.1 s"]
    F --> H{"SQL allowed?"}
    G --> H
    H -->|No| Y["Query FAILED<br/>refusal in audit log"]
    H -->|Yes| I["Run the query"]
    I -->|"Too slow, cancelled or out of memory"| Z["Stopped, reason saved"]
    I -->|Finished| J["Server saves the result for 24 hours"]
    J --> K["Client gets JSON or Arrow"]
```

1. The API authenticates the key, reserves a place in the project's queue and saves the query as `QUEUED` with its deadline.
2. The scheduler picks the project that has used the least worker time for its weight, first in, first out inside it.
3. The server resolves which dataset versions the key may read *now*. The pool returns a warm worker with exactly that set, or binds a clean one.
4. The worker checks the SQL with DuckDB's own parser, then streams Arrow batches over the socket. Nothing reads ahead further than a few batches, so a slow writer slows the worker, not memory.
5. The server counts bytes, keeps up to 1 MB inline, and otherwise writes segments of up to 16 MB and then a manifest. Both are sizes before compression, because that is what readers hold in memory. Workers cut batches with large values, and a single row may have at most 16 MB.
6. The query becomes `SUCCEEDED` in the same transaction that saves the result record.

Every change of state is one conditional update on the current state and attempt number. A late message changes nothing, and repeating a change is harmless, because the answer to a commit can get lost.

**Clean-up knows every object before it is written.** The key of a dataset file is first saved as due for deletion, and the metadata that refers to it cancels that. Result objects share a prefix per query, which is deleted unless the query succeeds. Unfinished objects are deleted a minute late (`write_grace_secs`), because the store may still complete a write whose sender is gone.

**Stopping** is one path for cancels, deadlines and size limits: interrupt every 50 ms, then after 2 seconds the guard kills the engine.

## Life of a dataset version

```mermaid
flowchart TD
    A["Upload Parquet or CSV"] --> B["Server saves the file in storage"]
    B --> C["Client commits"]
    C --> D["Worker checks the new files<br/>it reads CSV, the server saves it as Parquet"]
    D --> E{"All files good?"}
    E -->|No| F["Version FAILED<br/>current data stays"]
    E -->|Yes| G["Version READY<br/>new queries use it"]
    G --> H["Replaced version can be restored for 7 days"]
    H --> I["Its files are deleted<br/>unless another version uses them"]
```

## Isolation layers

| Layer | How |
| --- | --- |
| 1. Grants | Only granted datasets exist as views in the worker |
| 2. SQL policy | Allowlists of statement, expression and function kinds over `json_serialize_sql` output |
| 3. DuckDB lockdown | `allowed_paths` with exact URLs, external access off, configuration locked |
| 4. Credentials | Presigned GET URLs, one object each, short-lived. A worker has no key at all |
| 5. Process and container | Guard and engine as separate processes; engine has seccomp, `no_new_privs`, Landlock where available; container is non-root, read-only, without capabilities, with memory, CPU and process limits |
| 6. Network | An internal network with a gateway only, which passes on reads of objects in one bucket |
| 7. gVisor or microVMs | Not in the MVP. **Required before open sign-up** |

The isolation suite runs its attacks a second time with layers 1 and 2 switched off.

A worker is bound once, to a project *and* the exact dataset versions its key may read. It is never bound again: a different project, grant or version means a new engine process with an empty spill directory.

## Reuse record

The rule was to build only what no maintained component does.

### Reused as it is

| Need | Component | Why |
| --- | --- | --- |
| SQL engine and SQL parser | DuckDB 2.0.1 LTS | Named by the review. Its own parser also feeds the policy, because two parsers that disagree are a bypass |
| Reading datasets | DuckDB `httpfs`, signed official build | Range reads and caching are done |
| Object storage client | `object_store` | Uploads, multipart and URL signing for any S3 store |
| Results format | Arrow IPC with zstd | Same format in the worker, in storage and for clients |
| HTTP, contract, limits, cache | `axum`, `utoipa`, `governor`, `moka` | Named by the review |
| Metadata, migrations | PostgreSQL, `sqlx` | Row-level security and partitions are built in; queries are checked at compile time |
| Process sandbox | `seccompiler` (Firecracker), `landlock` | Hand-written filters go wrong. `seccompiler` was archived in August 2026: small and stable, but to be replaced, best with an allowlist |
| Development object store | RustFS | Apache-2.0. MinIO no longer publishes community binaries |
| Base image | Google distroless | No shell or packages to exploit or patch |

### Adapted ideas

| Idea | From | What changed |
| --- | --- | --- |
| Running limit, queue limit, weight | Trino resource groups | Flat, one per project |
| Result segments in object storage | Trino spooling protocol | A durable query ID instead of polling `nextUri` |
| One engine per tenant | MotherDuck, ClickHouse Cloud | Bound per project and grant set, thrown away afterwards |
| Fair sharing of worker time | Start-time fair queueing (Goyal et al. 1996) | About 200 lines in `fair.rs`, with simulations as tests |
| `Idempotency-Key` | Stripe | Unique per project, compared by request hash |

### Built here, and why

| Part | Why no existing part fits |
| --- | --- |
| Worker pool and guard | Kubernetes or a job runner would need rights on the host, and start in seconds, not milliseconds |
| Protocol, about 200 lines | gRPC adds a stack for one socket on one host. It is versioned, so workers can move later |
| Scheduler | Durable job queues do not combine fairness, warm affinity and a deadline that includes waiting |
| SQL policy | DuckDB has no allowlist of functions |

**Considered and not used:** Redis (nothing needs it on one host), a message broker (PostgreSQL holds the state), Keycloak or OIDC (production increment), Kubernetes (one host).

## Decisions that differ from the review

| Review | Here | Reason |
| --- | --- | --- |
| Short-lived credentials for a prefix | Presigned URLs for single objects | The fallback the review itself names. Works with every S3 store and is narrower than a prefix |
| Docker restarts a worker after each use | The guard replaces the engine process in place | Measured: Docker delays repeated restarts from 0.3 s to 13 s after eight kills. In place it takes well under a second. Same container, new process, empty spill directory |
| `httpfs` linked into the binary | The signed extension file in the image | Not available as a static build through the crate |
| DuckDB checks the extension's signature at every start | Its hash is checked once, when the image is built | The check took longer than anything else in giving a worker to another project. The file is as protected as the program itself: owned by root, in a read-only image. Unsigned extensions are switched off again before the engine learns of any project, and the isolation suite tests that |
| OpenTelemetry in the technology list | Prometheus and structured logs only | The review puts full tracing in the production increment |
| A refresh creates version 2 | Upload, then commit; `append` or `replace` | Same immutable file lists, but the customer decides when a version is complete |
| `QUEUED` leads to three states | Also `FAILED` | A queued query can fail before a worker accepts it, for example when storage is down |

## Assumptions

The review leaves these open. They are choices, not facts; check them with the first users.

- Whoever writes SQL may be hostile. For now [only internal services](operations.md#use-by-internal-services) use AQS, but one of them can have a bug, lose its key or pass on input from outside. Sign-up is not open.
- Any S3-compatible store works. Compose uses RustFS; AWS S3 needs only other settings.
- Data may live in one region that you choose. AQS does nothing about residency.
- SQL text is kept for 30 days and results for 24 hours. Both are settings.
- Planned downtime for upgrades is acceptable.
- One host with a few to a few dozen workers.
- The CSV reader's own type detection is good enough. New files take the types of the version they join.
