# Operations

## Use by internal services

For now, only your own application services use AQS. Customers get no keys.

- **Keep the API off the internet.** By default only the same host can reach it. For services on other hosts, use a private network and [HTTPS](#https) with your own certificate.
- **Give each service a project and a key of its own.** It then cannot read the data of another service or use up its limits, and a leaked key can be replaced alone.
- **Give a key the smallest role that works:** `reader` with grants to query, `writer` to load data. Keep `org_admin` keys to yourself.
- **Never put input from users into the text of a query.** Whoever controls the SQL can read everything that the service's key can read. Send values in `params`, and choose names of datasets and columns from a fixed list.
- **Set limits and quotas for each project,** so that one faulty service does not take all workers.

If a service lets strangers write SQL, this is no longer internal use: [more isolation](requirements.md#known-limitations) has to come first.

## Settings

The server reads a TOML file (`--config` or `AQS_CONFIG`), then environment variables. `AQS_RESULTS__TTL_SECS=3600` sets `results.ttl_secs`. Unknown names are refused at start.

| Variable | Default | Meaning |
| --- | --- | --- |
| `AQS_DATABASE__URL` | required | The service role. The server refuses a role that bypasses row-level security, such as a superuser |
| `AQS_DATABASE__LOCK_WAIT_SECS` | 30 | [Only one server](#only-one-server) may use a database. How long a new one waits for the end of the one before |
| `AQS_STORAGE__BUCKET`, `__REGION`, `__ENDPOINT` | bucket required | Leave the endpoint empty for AWS |
| `AQS_STORAGE__ACCESS_KEY_ID`, `__SECRET_ACCESS_KEY` | instance role | Needs get, put, delete and list on the bucket |
| `AQS_STORAGE__WORKER_ENDPOINT` | same endpoint | If workers reach the store under another name |
| `AQS_SECRETS__MASTER_KEY` | required | 64 hex digits |
| `AQS_LISTEN` | `0.0.0.0:8080` | The API. [Put HTTPS in front](#https) |
| `AQS_INTERNAL_LISTEN` | `127.0.0.1:9090` | `/metrics`, `/readyz`. Never expose it |
| `AQS_TRUST_FORWARDED_FOR` | `false` | Set to `true` only behind your own proxy. It decides which address the audit log shows, and whom the [limit for unknown keys](#unknown-keys) applies to |
| `AQS_RESULTS__TTL_SECS` | 86400 | Life of results |
| `AQS_RETENTION__SQL_TEXT_SECS` | 2592000 | Life of encrypted SQL text |
| `AQS_RETENTION__REPLACED_VERSIONS_SECS` | 604800 | How long a replaced dataset version can be restored before its files are deleted. At least `AQS_RETENTION__DATASET_GRACE_SECS` (2 hours) applies, because queries may still read them. To keep them for good, set 3153600000 (100 years) |
| `AQS_RETENTION__WRITE_GRACE_SECS` | 60 | Wait before the objects of a failed query or upload are deleted. The store may still be finishing a write that was cut off |
| `AQS_UPLOADS__MAX_FILE_BYTES` | 10 GB | Per file |
| `AQS_UPLOADS__MAX_CONCURRENT`, `__MAX_CONCURRENT_PER_PROJECT` | 32, 8 | Open uploads. Each holds up to 24 MB in memory. Others wait 5 s, then get `429` |
| `AQS_UPLOADS__IDLE_TIMEOUT_SECS` | 30 | Ends an upload that sends nothing |
| `AQS_UPLOADS__MIN_BYTES_PER_SECOND` | 65536 | Ends an upload that is slower on average, after the idle timeout as a start |
| `AQS_RESULTS__MAX_CONCURRENT_READS`, `__MAX_CONCURRENT_READS_PER_PROJECT` | 32, 8 | Open reads of stored results. Each holds up to one 16 MB segment. Answers from inline results have a quarter of this for themselves, shared by size, so many small ones fit |
| `AQS_RESULTS__READ_GRACE_SECS`, `__MIN_BYTES_PER_SECOND` | 30, 65536 | The same for clients that read an answer. Too slow ones lose the connection |
| `AQS_MAX_LIMITS__…` | See below | [The most an organization may set](#the-most-an-organization-may-set) for its projects |
| `AQS_EXECUTION__WARM_SECS` | 180 | How long an idle worker stays with its project |
| `AQS_LOG` | `info` | Log filter; logs are JSON |

Workers read `AQS_WORKER__MEMORY_MB`, `__THREADS`, `__SPILL_MB`, `__SPILL_DIR`, `__SOCKET`, `__HTTP_PROXY`, `__REQUIRE_SANDBOX` and `__REQUIRE_LANDLOCK`. **`MEMORY_MB` must equal the container's memory limit;** DuckDB gets 60% of it. All others are in `crates/aqs-server/src/config.rs` and `crates/aqs-worker/src/config.rs`.

### Only one server

Limits, places and the queue are in the memory of the server, and at its start it takes over all queries that run. So it holds a lock in PostgreSQL (`pg_advisory_lock`) for as long as it runs:

- A second server on the same database waits for 30 seconds and then ends with `another AQS server uses this database`. Stop the old one before you start the new one; rolling updates do not work.
- When the host of a server dies, PostgreSQL gives the lock back after about 25 seconds.
- A server that loses its connection takes the lock again. If another one was faster, it ends at once.
- The lock belongs to a session. Connect to PostgreSQL directly, or through a pooler in session mode, not in transaction mode. It is one connection more than `AQS_DATABASE__MAX_CONNECTIONS`.

### Unknown keys

Requests with keys that the server does not know are limited for each client: 10 per second, with a burst of 100. A client is an IPv4 address or an IPv6 network (/64). A key that was good since the start of the server does not count.

- **Behind a proxy, set `AQS_TRUST_FORWARDED_FOR=true`.** Otherwise all clients have the address of the proxy and share one limit, so one of them can keep the first requests of the others out.
- **Without a proxy, leave it at `false`.** Otherwise a client can name another address in each request, and the limit does not hold.
- The server looks up 4 unknown keys at a time. A request that waits longer than 5 seconds for that gets `503` with `Retry-After`.

### The most an organization may set

**Keep `org_admin` keys to yourself and give each service a key of its own project.** An `org_admin` key creates projects and sets their limits, up to the maximums of the installation. Lower these before you give such a key to anyone else:

| `AQS_MAX_LIMITS__…` | Default |
| --- | --- |
| `MAX_RUNNING`, `MAX_QUEUED`, `WEIGHT` | 1000, 100000, 1000 |
| `MAX_RESULT_BYTES` | 107374182400 (100 GB) |
| `REQUESTS_PER_SECOND`, `REQUEST_BURST` | 1000, 5000 |
| `MAX_STORED_BYTES`, `MAX_COMPUTE_MS_PER_MONTH` | None. When set, no project is without this quota or above it |

**With several organizations, set at least `MAX_RUNNING`, `WEIGHT` and the two quotas.** With the defaults one of them can take nearly all workers. A lower maximum also holds for limits that were saved before. It counts for each project, and an organization can create more projects. `org_admin` keys themselves get 50 requests per second with a burst of 100, or these maximums if they are lower.

**All keys of a project share its request limit,** and all `org_admin` keys share that of the organization. A fifth of the limit is kept for keys that use little of it. So one key alone gets the whole `requests_per_second`, but only 80% of `request_burst` at once, and a busy key does not lock out the others. With a burst of 1 there is nothing to keep. A higher limit works at once, but the larger burst has to fill up first. `admin` keys can list, create, rotate and revoke keys also when their project is over the limit, 20 times at once and then once per second.

## Sizing

Reserve 2 CPUs and 8 GB for the server and the system. Divide the rest among workers: 1 to 4 GB per DuckDB thread. A 16 CPU, 64 GB host fits 7 workers with 2 CPUs and 8 GB each. **Do not start more workers than CPUs allow;** a queue is faster than overload. [Measured numbers](#measured-baseline) are below.

Spill space is on the Docker data disk, up to `SPILL_MB` per worker.

## Deployment notes

- Set `AQS_VERSION` in `.env` to a tag you build, not `local`, so that you can roll back.
- **Never offer `AQS_BIND` to a network without HTTPS.** Use the [included proxy](#https) or your own. Your own must also limit how long clients may take to send their headers, how many connections one address may open and how many requests it may send: the server waits for headers without limit, and its own rate limit starts after the login. Set `AQS_TRUST_FORWARDED_FOR=true` only behind a proxy that overwrites `X-Forwarded-For`.
- **Objects in AWS S3:** see [below](#aws-s3).
- **Other object stores outside the host:** workers sit on an internal network. Adapt [`compose.aws.yaml`](../compose.aws.yaml) and [`deploy/s3-gateway.conf.template`](../deploy/s3-gateway.conf.template). A plain CONNECT proxy also works through `AQS_WORKER__HTTP_PROXY`, but it cannot tell buckets apart or refuse writes.
- Give PostgreSQL its own host or a managed service if you can. Run `aqs migrate --service-role aqs_app` as the owner role, then point `AQS_DATABASE__URL` at the service role.
- **A database on another host needs `?sslmode=verify-full`** at the end of both addresses, `AQS_DATABASE__URL` and the one for `aqs migrate`. Without it the connection may be unencrypted, and nobody checks that it is the right server. Public certificate authorities are known already. For any other, such as that of Amazon RDS, mount its certificate into both containers and add `&sslrootcert=/path/to/ca.pem`.
- **Check that the kernel has Landlock:** `cat /sys/kernel/security/lsm` should list it. Without it, workers start anyway and log that one layer is missing. Set `REQUIRE_LANDLOCK=true` in `.env` to refuse that.
- **Workers reach the store only through `s3-gateway`,** which passes on reads of objects in the one bucket.
- **Results from before the limit of 16 MB per row** can need much more memory to read. They expire after 24 hours. Delete them earlier if the projects do not trust each other.
- Images are pinned by digest. Update the digests when you want their security fixes.
- Add bucket lifecycle rules. **Abort incomplete multipart uploads after 1 day:** after a crash, nothing else removes them. As a safety net, also expire `*/q/*` after a few days if the store can match it.

## HTTPS

`compose.https.yaml` puts nginx in front of the API on ports 80 and 443, and the API's own port is no longer published. It needs Docker Compose 2.24.4 or later. Add to `.env`:

```sh
AQS_DOMAIN=aqs.example.com
COMPOSE_FILE=compose.yaml:compose.https.yaml   # with AWS: compose.yaml:compose.aws.yaml:compose.https.yaml
```

**With a certificate from Let's Encrypt, which is the default:** the domain must point to this host, and ports 80 and 443 must be reachable from the internet. By using it you accept [their terms](https://letsencrypt.org/repository/). nginx requests the certificate at the first start and renews it. Until it arrives, usually within a minute, connections fail; `docker compose logs https` says why if it does not. Keep the volume `acme`: Let's Encrypt limits how often it issues the same certificate.

**With your own certificate,** for example inside a company network, also add:

```sh
TLS_CERTIFICATE=files
TLS_DIRECTORY=/etc/aqs-tls   # contains fullchain.pem and privkey.pem
```

After replacing the files, run `docker compose exec https nginx -c /tmp/nginx/nginx.conf -s reload`. Nothing reminds you before they expire.

| For each client address | Limit |
| --- | --- |
| Requests | 100 per second, with bursts of 200; then `429` |
| Requests open at once | 200; then `429` |
| Time to send the headers | 10 s |
| Pause while sending a body | 30 s |

Many users behind one company address share these limits. Change them in [`deploy/https/nginx.conf.template`](../deploy/https/nginx.conf.template). Plain HTTP gets `403` instead of a redirect, so that a client that sends its key unencrypted is noticed. The proxy listens on IPv4 only, because Docker hides the addresses of IPv6 clients. It does not protect against a distributed attack.

`python3 scripts/https_test.py` tests both kinds of certificate, the second with Pebble, the test server of Let's Encrypt. CI does this.

## AWS S3

`compose.aws.yaml` replaces the bundled store with a bucket in AWS. Choose the store before the first start: this does not move objects from one to the other.

1. Create the bucket, with public access blocked and [lifecycle rules](#deployment-notes). AQS does not create it.
2. Create a key that may do only this:

   ```json
   {"Version": "2012-10-17", "Statement": [
     {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:ListBucketMultipartUploads"], "Resource": "arn:aws:s3:::BUCKET"},
     {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"], "Resource": "arn:aws:s3:::BUCKET/*"}
   ]}
   ```

3. Run `deploy/make-env.sh`. In `.env`, replace `S3_ACCESS_KEY` and `S3_SECRET_KEY` with that key and add:

   ```sh
   AQS_BUCKET=BUCKET
   S3_REGION=eu-west-1
   COMPOSE_FILE=compose.yaml:compose.aws.yaml   # every docker compose command then uses both
   ```

4. Start as usual. It needs Docker Compose 2.24.4 or later.

**Workers still have no route to the internet.** They reach S3 through `s3-gateway`, an nginx that passes on only reads of objects in this one bucket. Even with a stolen AWS key, a compromised worker cannot write anywhere or reach another bucket. Traffic between worker and gateway is plain HTTP on the internal network; from the gateway on it is TLS with a verified certificate. The gateway's log has paths, not signatures.

Regions under `amazonaws.com.cn` and access points are not supported by this file.

**[Test it with your account](../dev/aws-s3-test.md)** before you rely on it. This needs a second, empty bucket; it uploads about 20 MB, runs queries, checks what workers can reach, and empties the bucket again:

```sh
cp deploy/aws-test.env.example .env.aws      # fill it in; git ignores it
docker build -t aqs:local .
python3 scripts/aws_test.py
```

`python3 scripts/aws_test.py --local` runs the same against RustFS under the AWS host name. CI does this.

## Monitoring

The internal listener is on the loopback address of the server's container. To scrape it, set `AQS_INTERNAL_LISTEN=0.0.0.0:9090` for the server in a Compose override file and put Prometheus on the `metadata` network, never on `workers`. Then load [`deploy/alerts.yml`](../deploy/alerts.yml).

| Question | Metric |
| --- | --- |
| Is it up? | `aqs_database_up`, `aqs_storage_up`, `aqs_workers{state}`, `/readyz` |
| Are customers waiting? | `aqs_queue_seconds`, `aqs_queue_depth`, `aqs_queue_rejections_total`, `aqs_worker_acquire_seconds` |
| Do queries fail? | `aqs_queries_total{state,code}`, `aqs_worker_exits_total{reason}` |
| Do they stop when told? | `aqs_interrupt_to_stop_seconds`, `aqs_worker_kills_total` |
| Is expired data deleted? | `aqs_retention_backlog`, `aqs_housekeeping_failures_total{step}` |
| Do clients open too much at once? | `aqs_busy_rejections_total{what}`, `aqs_rate_limited_total{who}`, `aqs_slow_bodies_total`, `aqs_slow_downloads_total` |
| Do projects reach their quotas? | `aqs_quota_projects{quota,level}`: `warning` from 80%, `reached` from 100%; `aqs_quota_rejections_total{what}` |
| Is memory close to the limit? | `aqs_worker_peak_rss_bytes` next to `aqs_worker_engine_memory_bytes` |
| Is someone probing? | `aqs_auth_failures_total`, `aqs_denied_requests_total{status}`, `aqs_policy_refusals_total`; then see [Attacks](#attacks) |

Metrics carry no project or query IDs. Logs do: search for `request_id` or `query`.

## Quotas

Both are off until you set them per project with `PUT /v1/projects/{id}/limits`. That call replaces all limits, so read them first and send them back changed. `null` turns a quota off.

| Limit | Counts | When it is reached |
| --- | --- | --- |
| `max_stored_bytes` | Everything the project occupies: current data, replaced versions, deleted datasets, uploads, results and the text of queries, until they are deleted | Uploads get `403 QUOTA_EXCEEDED`. Queries still run, but results above 1 MB fail and SQL above 64 KB is refused. Smaller ones have some room beyond the quota: 64 MB for text and 256 MB for results. When that is used up too, queries get `403` or fail with `QUOTA_EXCEEDED`. Then delete queries, raise the quota, or wait: results are deleted after 24 hours and text after 30 days |
| `max_compute_ms_per_month` | Time of queries and commits in the calendar month, in UTC | New queries and commits get `403 QUOTA_EXCEEDED`, waiting ones fail with it. Results and uploads still work |

`GET /v1/quotas` shows every role of the project what it has used, what occupies the storage and when the month ends. The organization key reads the same for each project with `GET /v1/projects/{id}/quotas`.

From 80% on, the server logs the project once and `deploy/alerts.yml` raises an alert. It looks every minute. A quota of 0 blocks a project on purpose and raises none.

- **Space comes back late:** 2 hours after a dataset is deleted, 7 days after a version is replaced. Unused uploads count until they are deleted or expire.
- **Work that is running may pass a limit.** Compute time counts when a query ends, and results that are written at the same time do not see each other. Uploads cannot pass the storage limit together.
- Converting CSV to Parquet is not checked. The Parquet files are nearly always smaller.

## Backup and restore

```sh
deploy/backup.sh aqs-$(date +%F).dump     # daily, copied off the host
deploy/restore.sh aqs-2026-12-28.dump     # replaces the metadata
```

- **A backup that cannot be restored changes nothing.** It goes into a second database first; the server only stops for the exchange. If the server then does not start, the old metadata is still in the database `aqs_replaced`.

- **Keys that were revoked after the backup work again, and so do secrets that were replaced since.** Before you restore, write down the revoked keys: `GET /v1/keys` of each project and `aqs org-key list` show them. Revoke them again right after it, and rotate again what was rotated because of a leak. If the old database is lost, nothing lists them any more: replace all keys.
- `scripts/deployment_test.py` runs both: with a damaged file, over live metadata, and on an empty volume. Still, restore a real backup once before the first service depends on it.
- **Datasets live only in object storage.** Turn on bucket versioning or replication. Deleted datasets keep their files for 2 hours and replaced versions for 7 days, so an older database can point to files that are gone.
- **Without the master key,** stored SQL text is unreadable and queued queries cannot resume. Datasets, keys and results still work.

## Upgrades

1. Back up.
2. Build the new image, `docker compose up -d`. `migrate` runs first; the server refuses a schema it does not know.
3. Queued queries resume. Running ones get 15 seconds, then fail as `SERVER_RESTARTED`, which clients may retry.

Rolling back needs the previous image, and the backup if the schema changed. Server and workers must have the same version.

**DuckDB upgrades** need a review, at least once a year (2.0 support ends in October 2027). Change the version in `Cargo.toml` and the hashes in `Dockerfile` and `scripts/dev-deps.sh`. `functions.rs` then lists every new function; add each to the allowed or the denied file.

### Vulnerable images

`scripts/scan_images.sh` looks for known vulnerabilities in `aqs:local` and in every image that the Compose files use. CI runs it every night, because new ones appear without a commit. It fails for critical ones that have a fix, and in our own image for high ones too. The others are listed in the log.

GitHub mails a failed nightly run to whoever last changed the schedule in `ci.yml`. Then:

1. Pull the tag again and put the new digest into the Compose file or the `Dockerfile`.
2. If there is no newer image and the flaw does not matter here, add it to `.trivyignore.yaml` with a reason and an end date.

## Incidents

| Symptom | Do |
| --- | --- |
| `503` on every request | PostgreSQL is down. Running queries save their state when it is back within a minute |
| Queries fail with `STORAGE_UNAVAILABLE` | Check the store and `/readyz`. Clients can retry |
| The server ends with `another AQS server uses this database` | Another one runs, maybe on another host: [only one may](#only-one-server). `SELECT client_addr FROM pg_stat_activity WHERE application_name = 'aqs-server-lock'` shows where |
| `aqs_workers` is 0 | `docker compose logs worker`. "cannot connect" means the socket volume; "sandbox" means the kernel refuses seccomp or `no_new_privs` |
| One project fills its queue | Lower `max_running` or `weight` with `PUT /v1/projects/{id}/limits`. It works at once |
| A project gets `QUOTA_EXCEEDED` | See [Quotas](#quotas). A higher limit works at once |
| A leaked API key of a project | `DELETE /v1/keys/{id}` works at once. **If it was an `admin` key, also revoke the keys it made or rotated:** look for its ID with `key.create` and `key.rotate` in `GET /v1/audit-logs`. To keep a key and its grants, rotate it with `"overlap_secs": 0` instead. Its running queries continue: find them with `GET /v1/queries` and cancel them. Then look at [what it did](#attacks) |
| A leaked organization key | [Replace it](#organization-keys). No API request can do this |
| A leaked master key | Set a new one and restart. Open cursors and stored SQL text become unreadable |
| Many `QUERY_OUT_OF_MEMORY` | Give workers more memory and run fewer of them |
| A suspected escape from a worker | `docker compose stop worker`, keep the containers, revoke the project's keys. The worker held signed URLs for that project's granted files only |

One host means planned downtime and no failover. Say so in the service agreement.

### Organization keys

Only the operator can list, create and revoke them, on the server itself. A running server refuses a revoked one after 10 seconds at most. Create the new key first:

```sh
docker compose exec server /usr/local/bin/aqs org-key list      # organization ID, name, key ID, ...
docker compose exec server /usr/local/bin/aqs org-key create --organization ORGANIZATION_ID
docker compose exec server /usr/local/bin/aqs org-key revoke KEY_ID
```

Both changes are in the audit log of the organization: `GET /v1/audit-logs` with an organization key.

### Attacks

The alerts of the group `aqs-security` say that something happens. The access log says who: each line `request` has `source`, and for known keys `api_key`, `project` and `organization`. The audit log has changes and refused SQL.

| Alert | First look |
| --- | --- |
| `AqsKeyGuessing` | `source` of the lines with status 401. Block the address in front of the proxy. If many share one `source` that is your own proxy, `AQS_TRUST_FORWARDED_FOR` is off |
| `AqsAccessProbing`, `AqsPolicyProbing` | `api_key` of the lines with status 403 and 404, `query.policy` in the audit log. Ask its owner; revoke the key if they do not know about it |
| `AqsRateLimited`, `AqsQueueFull`, `AqsPlacesTaken` | `project` of the lines with status 429. Limits hold for each project, so others should not notice. Lower `requests_per_second` or `max_running` if they do |
| `AqsSlowClients` | Slow networks cause this too. Many at once from one `source` do not |

```sh
# Who sent the most refused requests?
docker compose logs --no-log-prefix server | grep '"message":"request"' |
  jq -r 'select(.status | test("401|403|404|429")) | [.status, .source, .api_key // "-", .project // "-"] | @tsv' | sort | uniq -c | sort -rn | head
```

**Keep logs outside the host.** Compose keeps the last 250 MB of each container, so that a flood of requests cannot fill the disk, and a replaced container loses its logs.

**Dropping old `queries` partitions:** nothing does this automatically. `query_results` refers to `queries` and is not partitioned, so PostgreSQL refuses a plain `DROP TABLE`. As the owner role, in this order: delete the `query_results` rows of that month, `ALTER TABLE queries DETACH PARTITION queries_YYYYMM`, then `DROP TABLE queries_YYYYMM`.

## Long tests on GitHub

**Actions → long-tests → Run workflow** starts the soak, large-data or load test, or all three at the same time on separate machines. The tables appear on the page of the run; logs and samples are attached to it for 30 days.

GitHub stops a job after 6 hours, so a soak takes 5 at most. Its machines are shared and vary in speed: wrong answers, growing memory and forgotten files show there, but take speed from a machine of your own. A push does not cancel these runs.

## Measured baseline

`scripts/load_test.py` against the Compose deployment on one 4-core, 15 GB machine: 4 workers with 1 CPU and 2 GB each, 2 projects, 500,000 rows per project, a mix of point lookups, aggregations and top-100 sorts. The load generator ran on the same machine. No query failed.

| Clients | Queries/s | p50 ms | p95 ms | p99 ms |
| --- | --- | --- | --- | --- |
| 2 | 70.7 | 28 | 37 | 40 |
| 4 | 102.6 | 39 | 52 | 58 |
| 8 | 109.1 | 72 | 92 | 102 |
| 16 | 106.4 | 150 | 175 | 186 |

With more busy projects than workers, workers have to be replaced to change projects, which takes about 250 ms. Projects therefore take turns of up to half a second. Four projects on three workers of 1 CPU and 768 MB, small aggregations, before and after turns were introduced:

| Clients | Queries/s before | after | p50 ms before | after |
| --- | --- | --- | --- | --- |
| 4 | 11.4 | 11.0 | 321 | 364 |
| 16 | 12.8 | 52.9 | 1,186 | 136 |
| 64 | 16.2 | 69.5 | 3,512 | 755 |

One client per project, as in the first row, gains nothing: each has only one query at a time. **Run at least as many workers as projects that are busy at the same time.**

Past one client per worker, more clients only wait longer. The data is small and warm, so this shows overhead and queueing, not scan speed.

## Large data

`scripts/size_test.py`, on 31 December 2026: 2 workers with 2 CPUs and 2 GB each on the same machine, generated data with 6 columns, about 20 bytes a row as Parquet and 69 as CSV. Times in seconds, as a client sees them. Cold means a new worker and an empty page cache; warm is the median of the next three. Every answer was compared with DuckDB on the local files.

| | 1 million rows | 10 million | 50 million |
| --- | --- | --- | --- |
| Parquet, upload and check | 0.2 | 0.7 | 4.0 (1.0 GB) |
| CSV, upload and conversion | 1.3 | 9.4 | 48 (3.4 GB) |

Adding one small file to a dataset takes equally long however many files it has, because only the new one is checked: 0.11 s with 100 files and 0.14 s with 1,000, measured on the development setup. When every commit checked all files, it was 3.1 s and 29 s.

| Query, cold / warm | 1 million rows | 10 million | 50 million |
| --- | --- | --- | --- |
| One row by id, sorted | 0.24 / 0.06 | 0.25 / 0.07 | 0.28 / 0.07 |
| One day of 1,000, sorted | 0.26 / 0.03 | 0.21 / 0.03 | 0.23 / 0.04 |
| One customer, not sorted | 0.19 / 0.02 | 0.30 / 0.09 | 0.72 / 0.22 |
| Sum by 50 categories | 0.21 / 0.03 | 0.30 / 0.11 | 0.73 / 0.46 |
| Top 10 of all customers (5% of the rows) | 0.21 / 0.03 | 0.49 / 0.27 | 2.3 / 1.9 |
| Search in text | 0.24 / 0.05 | 0.60 / 0.37 | 2.2 / 1.8 |
| Join with the customers | 0.21 / 0.03 | 0.42 / 0.20 | 2.9 / 2.4 |
| Sort all rows | 0.39 / 0.16 | 2.0 / 1.8 | 23 / 23 |

| One project, first, second and fourth query of the table | 1 million rows | 10 million | 50 million |
| --- | --- | --- | --- |
| Queries/s with 1 client | 26 | 15 | 5.3 |
| Queries/s with 8 clients | 52 | 28 | 8.9 |
| 95th percentile with 8 clients | 0.20 | 0.40 | 1.6 |

- **Sort files by the column that most queries filter on.** Such queries take the same time at any size, because DuckDB skips the other row groups.
- **1 GB per worker was enough for 50 million rows too.** Only the full sort got slower, 29 s instead of 23 s. It wrote 3 GB of spill files, so leave room for them.
- **A result of 1 million rows** is ready after 0.7 s. Reading all its pages as JSON takes 4 s.

The store ran on the same machine. Reading from S3 over a network will be slower, above all for cold queries. Wider rows also take longer. Measure with your own data before you promise numbers.

## Soak test

`scripts/soak_test.py` runs the Compose deployment under mixed load for hours, checks every answer, looks for stored objects that the database has forgotten, and compares memory, open files and storage between the second and the last quarter of the run. `--chaos-minutes` also kills, freezes and restarts services.

Six hours without injected failures, twice on 30 December 2026: 5 projects with a mix of work, one more that always has four long queries running or waiting, 3 workers of 768 MB, 4 cores. The second run has two changes: projects share the time of the workers (see below), and Compose sets `MALLOC_ARENA_MAX=2` for the server.

| | Before | After |
| --- | --- | --- |
| Steps, all of them right | 61,015 | 102,040 |
| Queries | 120,502 | 207,900 |
| Server memory, second and last quarter | 727 and 975 MB | 479 and 483 MB |
| Wait of the mixed projects, median | 1.5 s | 0.7 s |
| 95th percentile | 4.4 to 4.8 s | 2.9 to 3.1 s |
| Longest | 13.2 s | 11.3 s |
| Wait of the long queries, median | 9.1 s | 25.2 s |
| Longest | 14.9 s | 46.0 s |
| Long queries finished | 5,486 | 2,740 |

In both, the logs had no errors, no query was stuck and no deletion was late. The first run counted as failed because server memory grew. This was not a leak: of 958 MB, 285 MB were in use, 256 MB of them by the cache of results (`AQS_RESULTS__CACHE_BYTES`). The rest was freed memory that glibc kept in 13 heaps. Set `MALLOC_ARENA_MAX=2` in other deployments too.

### Where queries wait

Measured by recording every change of a worker in 3-minute runs of that load. Each waiting second is divided among what the workers were doing in it.

| Typical query of a mixed project, 1.6 s | Share |
| --- | --- |
| Workers run the long queries of the other project | 54% |
| Workers are being replaced, because they serve one project only | 38% |
| Workers run short queries of other projects | 6% |
| Other, including the project's own queries | 2% |

| Changed | Median wait |
| --- | --- |
| Nothing | 1.61 s |
| No long queries | 0.69 s |
| 6 workers on the same 4 cores | 0.97 s |
| No bursts | 1.56 s |

Giving a worker to another project takes about 0.1 s, measured with the shipped containers on one machine with 4 cores: 85 ms with one small dataset and 115 ms with ten. Before the engine was prepared ahead and datasets were opened in parallel, it was 361 and 427 ms. The table above is from before that change; a 3-minute comparison with the same mix afterwards had a median wait of 0.27 s instead of 0.5 s.

In those runs, and in the first six hours above, projects took turns by the number of queries, so the project with long queries got 54% of all worker time. Now they share the time itself. A project can fall behind by 3 s of work at most (`MAX_DEBT` in `fair.rs`), because the time in the queue counts towards the time limit of a query. The same load for 3 minutes, on the same day:

| | Median wait, mixed projects | Median wait, long queries | Longest wait |
| --- | --- | --- | --- |
| Turns by number of queries | 1.2 to 1.7 s | 7.9 s | 10.4 s |
| Shared time, at most 1 s behind | 0.9 to 1.2 s | 25 s | 35 s |
| **Shared time, at most 3 s behind**, two runs | 0.5 to 0.8 s | 22 and 30 s | 32 and 46 s |
| Shared time, at most 10 s behind | 0.8 to 1.0 s | 46 s | 60 s, the time limit |

The price is paid by projects that keep more long queries waiting than their share can serve: this one finished 30 instead of 54. Raise the `weight` of a project to give it more, or its `default_timeout_ms` to let its queries wait longer.

### Earlier runs

Six hours without injected failures, on 28 December 2026: 4 clients, 3 workers of 768 MB, 4 cores. All 192,330 steps were right, the logs had no errors, no query was stuck and no deletion was late.

| Median | Second quarter | Last quarter |
| --- | --- | --- |
| Server memory | 764 MB | 719 MB |
| PostgreSQL memory | 206 MB | 214 MB |
| Storage memory | 411 MB | 406 MB |
| Memory of all workers | 318 MB | 211 MB |
| Stored objects | 1,993 MB | 1,922 MB |
| Database | 133 MB | 298 MB |

The database grows with the history of queries, here by about 55 MB an hour at 31,000 queries an hour. This run did not look for forgotten objects yet.

One hour with a failure every 3 minutes, on the same day and setup: the server and the workers killed, PostgreSQL and the store frozen for up to 20 seconds and restarted, 19 failures in all. Of 30,718 steps, 33 failed, all during a failure or in the 45 seconds after it. No answer was wrong, no query was stuck, no deletion was late, and the database knew all 400 stored objects at the end.
