#!/usr/bin/env python3
"""Creates the labels, milestones and issues of the AQS backlog.

  scripts/github_backlog.py --markdown   writes docs/BACKLOG.md, no network
  scripts/github_backlog.py --create     creates everything through `gh api`

Safe to rerun: labels, milestones and issues that already exist (by title) are kept.
Issues whose key is in DONE are created and then closed.
"""
import json, os, subprocess, sys, time
R = os.environ.get('AQS_REPO', 'repos/md-nisar/aqs')
DRY = '--create' not in sys.argv
DONE = set('ws proto engine policy sandbox iso schema auth objstore sup results api sched states cancel recover datasets '
           'ingest grants admin audit retain obs openapi fault load deploy docs'.split()) | {'Continuous fuzzing, chaos and soak tests', 'Usage quotas and cost controls'}

def call(path, body=None, method=None):
    cmd = ['gh', 'api', f'{R}/{path}'] + (['-X', method] if method else []) + (['--input', '-'] if body is not None else [])
    r = subprocess.run(cmd, input=json.dumps(body) if body is not None else None, capture_output=True, text=True)
    if r.returncode == 0:
        return json.loads(r.stdout)
    if 'already_exists' in r.stdout:
        return None
    raise SystemExit(r.stdout + r.stderr)

def existing(path):
    out, page = {}, 1
    while True:
        got = call(f'{path}?state=all&per_page=100&page={page}')
        out.update({x['title']: x['number'] for x in got})
        if len(got) < 100:
            return out
        page += 1

seen = {} if DRY else {'milestones': existing('milestones'), 'issues': existing('issues')}
count = 0
def gh(path, body):
    global count
    if DRY:
        count += path == 'issues'
        return {'number': count}
    if path in seen and body['title'] in seen[path]:
        return {'number': seen[path][body['title']]}
    time.sleep(0.5)
    return call(path, body)

for n,c,d in [('priority:P0','b60205','Blocks the MVP'),('priority:P1','d93f0b','Needed for the MVP'),('priority:P2','fbca04','After the MVP'),
 ('area:worker','5319e7','Sandboxed execution'),('area:server','1d76db','API, scheduler, results'),('area:store','0e8a16','PostgreSQL and object storage'),('area:security','e11d21','Isolation and access control'),('area:ops','c5def5','Deployment and operations'),('area:test','bfd4f2','Test suites')]:
    gh('labels',dict(name=n,color=c,description=d))
MS=[('M1: Prove it','Sandboxed worker, S3 lockdown, kill and restart, against hostile queries.'),
('M2: Thin slice','One API key, one dataset version, one query, one stored result, end to end.'),
('M3: Lifecycle','Queue, fairness, deadlines, cancellation, restart recovery.'),
('M4: Tenancy and catalog','Grants, limits, uploads, versions.'),
('M5: Harden','Fault injection, load tests, runbook, deployment.'),
('M6: Production increment','Open sign-up requirements. Not part of the MVP.')]
ms=[gh('milestones',dict(title=t,description=d))['number'] for t,d in MS]
I=[ # key, ms, prio, areas, title, why, acceptance, deps
('ws',0,0,'ops','Cargo workspace, CI and pinned DuckDB build','Six crates; only `aqs-worker` depends on DuckDB, so the trust boundary is checked by the compiler.',['Workspace builds on stable Rust with DuckDB 2.0.1 pinned','CI runs fmt, clippy with warnings denied, and tests','A check fails if any crate other than `aqs-worker` and the `aqs-cli` entry point pulls in DuckDB'],[]),
('proto',0,0,'worker','Versioned server/worker protocol','Unix socket with length-prefixed frames: postcard for control, Arrow IPC for data.',['First frame carries a protocol version; a mismatch is refused','Oversized frames are rejected before allocation','Round-trip tests for every message'],['ws']),
('engine',0,0,'worker security','DuckDB adapter and lockdown','One locked in-memory instance per worker, with views over an exact file allowlist.',['Settings applied in a tested order and configuration locked','Results stream with `stream_arrow`, never `query_arrow`','Interrupt repeats every 50 ms until the query returns','Bound parameters are supported'],['ws']),
('policy',0,0,'worker security','SQL policy from DuckDB\'s own parser','Allowlist over `json_serialize_sql` output, run inside the worker.',['Exactly one SELECT statement','Table functions, scalar functions and node types are allowlisted','`query()`, `query_table()` and quoted file paths are refused','Every table reference must be a granted dataset or a CTE in scope'],['engine']),
('sandbox',0,0,'worker security','Worker guard and process sandbox','A small parent process ends the DuckDB process on command, wipes spill space and respawns it.',['Child has no inherited environment and no way to open a second server connection','seccomp blocks exec, ptrace, new Unix sockets and kernel attack surface','A killed worker is back in the pool quickly under repeated kills','OOM kills are reported as such'],['proto','engine']),
('iso',0,0,'test security','Isolation suite','Hostile queries against two seeded projects over real S3.',['Passes with the grant and SQL policy layers switched off','Every known bypass is kept as a test','New-function check compares the engine function list with the reviewed allowlist'],['policy','sandbox']),
('schema',1,0,'store security','Metadata schema with row-level security and partitions','PostgreSQL schema for the revised data model.',['All tables from the revised schema exist','`queries`, `usage_events` and `audit_logs` are partitioned by month','RLS keyed by project is forced; the service role cannot bypass it','Audit rows cannot be updated or deleted by the service role'],['ws']),
('auth',1,0,'server security','API keys and authentication','256-bit random keys, stored as a digest with a lookup prefix.',['Plaintext key is shown once and never stored','Rotation keeps at most two live secrets','Project always comes from the key, never from the request','`aqs bootstrap` creates the first organization and key'],['schema']),
('objstore',1,0,'store','Object storage layer','`object_store` for writes and presigned single-object GET URLs for workers.',['Opaque IDs in every path','Workers receive only short-lived read-only URLs','Works against an S3-compatible store in CI'],['ws']),
('sup',1,0,'server worker','Worker supervisor','Binds workers to a project plus its granted dataset versions.',['A used worker is never rebound to another project','Warm reuse, idle recycling and lease expiry','Losing a worker fails only its own query'],['sandbox','objstore']),
('results',1,0,'server store','Stored results, manifests and cursors','Small results inline; larger ones as compressed Arrow IPC segments plus a manifest.',['`SUCCEEDED` only after the manifest is saved','Signed cursors over segment and row offset','Result size limit is enforced while streaming','Results expire after 24 hours by default'],['sup']),
('api',1,0,'server','Query API with JSON and Arrow output','`POST /v1/queries` with `wait_ms`, status, results, list, delete.',['64-bit integers, HUGEINT and DECIMAL are JSON strings, with column types published','`wait_ms` returns short results in one round trip','Arrow stream by content negotiation','Idempotency keys: same body replays, different body is refused'],['auth','results']),
('sched',2,0,'server','Admission control and fair scheduling','Running limit, queue limit and weight per project.',['Full queue gives 429 with `Retry-After`','Worker time shared by weight across projects, FIFO inside one','Queue time counts against the deadline'],['api']),
('states',2,0,'server','Query state machine','Conditional updates on state and attempt number.',['Late messages cannot overwrite a final state','Model-based tests cover cancel, timeout and completion races'],['schema']),
('cancel',2,0,'server worker','Cancellation and timeouts','One path for user cancels and deadlines: interrupt, 2 s grace, kill.',['A query that ignores interrupts stops within 5 seconds','A cancel during FINALIZING reports that it came too late'],['sched','states']),
('recover',2,0,'server','Restart and dependency-failure recovery','Clean behaviour when the server, database or storage goes away.',['Queued queries resume after restart if the deadline allows','Running ones become FAILED and retryable','Database down gives 503; final states are retried briefly'],['states']),
('datasets',3,0,'server store','Dataset uploads and immutable versions','Upload into a managed prefix; a commit creates a version as an explicit file list.',['Streaming uploads without buffering the file','Versions are immutable once ready','Queries record the versions they used'],['api']),
('ingest',3,1,'worker server','Sandboxed inspection and CSV import','Customer files are only ever opened inside a sandboxed worker.',['Schema, rows and row groups recorded','CSV converted to Parquet on import','Layout warnings for badly sized files or row groups','A damaged file fails the version, not the service'],['datasets']),
('grants',3,0,'server security','Dataset grants and roles','Grants to a role or an API key.',['A key only sees datasets granted to it','Two keys with different grants never share a worker'],['datasets']),
('admin',3,1,'server','Project, key and limit administration API','Everything an operator needs without touching the database.',['Projects, keys, rotation and limits are managed over the API','Rate limits are keyed by project'],['auth']),
('audit',3,1,'server','Audit log and usage events','Append-only audit and metering.',['Security-relevant actions are audited with outcome, source address and request ID','Compute seconds, bytes scanned and bytes returned are recorded'],['api']),
('retain',3,1,'server store security','Retention and SQL text encryption','SQL text often holds personal data.',['SQL text and parameters encrypted at rest and purged after a set period; fingerprint kept','Expired results, abandoned uploads and deleted datasets are removed'],['results']),
('obs',4,1,'server ops','Metrics, structured logs and alert rules','Prometheus metrics on a separate internal listener.',['No metrics on the public API','Metrics listed in the review are exported, with no query or project labels','Basic alert rules ship with the repo'],['sched']),
('openapi',4,1,'server','OpenAPI contract and examples','Generated from the handlers.',['`/v1/openapi.json` is served and a committed copy is kept in sync by a test'],['api']),
('fault',4,0,'test','Lifecycle, fault injection and noisy-neighbour tests','Definition-of-done checks from the review.',['Killing the server at any point leaves no query stuck','An out-of-memory worker fails no other project\'s query'],['recover','cancel']),
('load',4,1,'test','Load test tool and baseline numbers','Capacity numbers from a repeatable script.',['Script reports throughput, latency percentiles and error rate','Baseline recorded in the docs'],['fault']),
('deploy',4,0,'ops security','Container image and Compose deployment','Non-root, read-only containers with resource limits; workers can reach only object storage.',['`docker compose up` gives a working service','Workers cannot reach PostgreSQL or the internet','No Docker socket is mounted'],['sup']),
('docs',4,1,'ops','README, runbook, backup and restore','Setup, deployment and day-2 operations.',['Setup steps verified from a clean checkout','Backup and restore tested once','Decision record of what was reused and what was built'],['deploy']),
]
P=[('Stronger sandbox: gVisor or microVMs','Required before untrusted public sign-up. Includes an external penetration test.'),('Customer buckets and secret management','Per-customer role assumption and storage connections.'),('Ingestion, compaction and DuckLake','Inserts, updates and snapshots; one catalog per project.'),('Versioned result cache','Key on project, grants, dataset versions, exact SQL, parameters, time zone and engine version. Only for provably deterministic queries.'),('Usage quotas and cost controls','Build on the usage events recorded by the MVP.'),('OIDC, custom roles and audit export','Single sign-on and organization administration.'),('OpenTelemetry tracing and service targets','Distributed traces and on-call runbooks.'),('Second server and upgrades without downtime','Failover and point-in-time recovery.'),('CSV and Parquet export','Direct downloads of stored results.'),('Continuous fuzzing, chaos and soak tests','Damaged Parquet files and random SQL; 6-hour memory growth.'),('Python and TypeScript SDKs','Generated from the OpenAPI contract.')]
num = {}
md = ['# Backlog', '', 'Generated by `scripts/github_backlog.py --markdown`. The same script creates the GitHub issues.', '']
for i, (t, d) in enumerate(MS):
    md += [f'## {t}', '', d, '']
    if i == 5:
        for t2, w in P:
            gh('issues', dict(title=t2, body=w + '\n\nDeferred by the architecture review; not part of the MVP.', milestone=ms[5], labels=['priority:P2', 'enhancement']))
            md.append(f"- [{'x' if t2 in DONE else ' '}] **{t2}.** {w}")
        continue
    for k, m, p, a, title, w, acc, dep in I:
        if m != i:
            continue
        done = k in DONE
        deps = ', '.join(f'#{num[x]}' for x in dep) or 'None'
        b = f'{w}\n\n### Acceptance criteria\n\n' + '\n'.join(f"- [{'x' if done else ' '}] {x}" for x in acc) + f'\n\n### Dependencies\n\n{deps}'
        num[k] = gh('issues', dict(title=title, body=b, milestone=ms[m], labels=[f'priority:P{p}'] + ['area:' + x for x in a.split()]))['number']
        if done and not DRY:
            call(f'issues/{num[k]}', dict(state='closed', state_reason='completed', body=b), 'PATCH')
        md += [f"### {num[k]}. {title} (P{p}){' — done' if done else ''}", '', b.replace('\n### ', '\n#### '), '']
if DRY:
    open(os.path.join(os.path.dirname(__file__), '..', 'docs', 'BACKLOG.md'), 'w').write('\n'.join(md).rstrip() + '\n')
print(num)
