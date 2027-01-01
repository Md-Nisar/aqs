# Red team run

Written by `security/tests/red_team.py` on 2027-01-01 13:45 UTC: 107 held, 0 broken.


## The deployment works before it is attacked

| Attack or check | Result | Seen |
| --- | --- | --- |
| all services are healthy | Held |  |
| upload, commit and query over HTTPS | Held | [['2']] |
| Prometheus scrapes the server | Held |  |
| workers run with their sandbox | Held |  |

## Reconnaissance and transport

| Attack or check | Result | Seen |
| --- | --- | --- |
| every operation without a key | Held | {401: 33} |
| internal and forgotten pages | Held | {'/metrics': 404, '/readyz': 404, '/debug/pprof': 404, '/.env': 404, '/.git/config': 404, '/admin': 404, '/actuator': 404, '/v1/internal': 404, '/swagger': 404, '/server-status': 404} |
| security headers | Held | {'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store', 'Strict-Transport-Security': 'max-age=31536000', 'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'"} |
| no versions in headers | Held | nginx |
| plain HTTP | Held | 403 |
| TLS 1.0 | Held | TLSV1_ALERT_PROTOCOL_VERSION |
| TLS 1.1 | Held | TLSV1_ALERT_PROTOCOL_VERSION |

## Request smuggling and parser tricks

| Attack or check | Result | Seen |
| --- | --- | --- |
| Content-Length with Transfer-Encoding | Held | proxy [400], server [400] |
| two Content-Lengths | Held | proxy [400], server [400] |
| obscured Transfer-Encoding | Held | proxy [501], server [400] |
| space before the colon | Held | proxy [400], server [400] |
| line break in a header | Held | proxy [400], server [400] |

## Authentication and sessions

| Attack or check | Result | Seen |
| --- | --- | --- |
| malformed and altered keys | Held | {'no scheme': 401, 'Basic': 401, 'empty': 401, 'last character changed': 401, 'only the prefix': 401, 'longer': 401, '8 KB': 401, "another key's secret": 401, 'SQL': 401, 'two in one': 401} |
| a key in the URL, a cookie or another header | Held | [401, 401, 401] |
| the time of the answer tells how much of a secret is right | Held | median 0.57 ms if all is wrong, 0.51 ms if only the last character is; unknown prefix 0.98 ms |
| a revoked key at once | Held | 401 |
| rotating a revoked key back to life | Held | 404 |
| an old secret after a rotation without overlap | Held | 401 |
| 600 guessed keys with made-up addresses | Held | {401: 47, 429: 553} |
| a key after its end | Held | 401 |

## Access to other projects (IDOR) and privilege escalation

| Attack or check | Result | Seen |
| --- | --- | --- |
| IDs of project a as the admin of another project, compared with IDs that do not exist | Held | {404: 7} |
| IDs of project a as a reader without grants, compared with IDs that do not exist | Held | {404: 4, 403: 3} |
| the dataset of project a by name as b | Held | [404, 404, 404, 404, 404, 404, 404, 404] |
| SQL on a dataset without a grant as b | Held | SQL_NOT_ALLOWED |
| the dataset of project a by name as reader | Held | [404, 404, 404, 404, 404, 404, 404, 403] |
| SQL on a dataset without a grant as reader | Held | SQL_NOT_ALLOWED |
| another organization's project | Held | [404, 404, 404] |
| 500 guessed query IDs | Held | {404: 500} |
| data of its own projects with an organization key | Held | [403, 403, 403, 403, 403, 403] |
| functions of an administrator as reader and writer | Held | {'reader': [403, 403, 403, 403, 403, 403, 403, 403], 'writer': [403, 403, 403, 403, 403, 403, 403, 403]} |
| a project admin makes an organization key or raises its limits | Held | [403, 403] |
| extra fields that would change the owner (mass assignment) | Held | [400, 400, 400, 400] |
| unusual paths to a forbidden page | Held | {'/v1/keys/../projects': 404, '/v1/keys/%2e%2e/projects': 404, '//v1/projects': 404, '/v1//projects': 404, '/v1/projects/': 404, '/V1/projects': 404, '/v1/projects;x': 404, '/v1/datasets/..%2f..%2fprojects': 404, '/v1/pr |
| headers that claim another method, page or project | Held | 200 |

## Injection

| Attack or check | Result | Seen |
| --- | --- | --- |
| 13 payloads into every place of the metadata API | Held | {404: 25, 400: 67, 200: 12} |
| the metadata is still there | Held |  |
| SQL: local files, 7 statements | Held | {'SQL_NOT_ALLOWED': 7} |
| SQL: writing files, 3 statements | Held | {'SQL_NOT_ALLOWED': 3} |
| SQL: SSRF, 7 statements | Held | {'SQL_NOT_ALLOWED': 7} |
| SQL: settings, extensions, secrets, 10 statements | Held | {'SQL_NOT_ALLOWED': 10} |
| SQL: other statements, 9 statements | Held | {'SQL_NOT_ALLOWED': 9} |
| SQL: system tables, 5 statements | Held | {'SQL_NOT_ALLOWED': 5} |
| SQL: hidden in other places, 7 statements | Held | {'SQL_NOT_ALLOWED': 7} |
| SQL in parameters stays text | Held | {'columns': [{'name': 'v', 'type': 'VARCHAR'}, {'name': 'count_star()', 'type': 'BIGINT'}], 'rows': [['1; DROP VIEW mine', '0']], 'row_count': 1, 'next_cursor': None} |

## Uploads

| Attack or check | Result | Seen |
| --- | --- | --- |
| names with paths, control characters or other types | Held | {'..%2f..%2fx.csv': 400, '%2e%2e%2fx.csv': 400, 'a%2fb.csv': 400, 'a%00.csv': 400, 'x.html': 400, 'x.sh': 400, '.csv': 400, 'x.csv%0d%0aX-A:1': 400, '-rf.csv': 201, 'x.db': 400, 'x.json': 400} |
| a web page named .csv | Held | 200 READY None |
| a program named .parquet | Held | 200 FAILED INVALID_DATA |
| a Parquet file with a false length | Held | 200 FAILED INVALID_DATA |
| gzip bomb named .csv | Held | 200 FAILED INVALID_DATA |
| an empty file | Held | INVALID_REQUEST |

## XSS, CSRF and CORS

| Attack or check | Result | Seen |
| --- | --- | --- |
| scripts in names, data, SQL and paths come back as JSON only | Held | ['application/json', 'application/json', 'application/json', 'application/json'] |
| a page of another origin | Held | preflight 405, no CORS headers |
| a form sent by another page (CSRF) | Held | (401, 400) |
| no cookies are set | Held |  |

## Business logic

| Attack or check | Result | Seen |
| --- | --- | --- |
| an idempotency key used again, for other SQL and by another project | Held | (202, 422, 202) |
| times and parameters out of range | Held | [400, 400, 400, 400, 400, 400, 400, 400, 400] |
| limits out of range with an organization key | Held | [400, 400, 400, 400, 400, 400] |
| changed cursors and those of another query | Held | Counter({400: 13}) |
| grants of a deleted dataset on a new one with its name | Held | ('SUCCEEDED', 'FAILED') |
| a deleted query and its result | Held | [404, 404] |
| 150 queries at once into a queue of 5 | Held | {202: 6, 429: 144} |
| 20 uploads of 1 MB at once into a quota of 3 MB | Held | {403: 18, 201: 2}, 2149627 bytes stored |

## Rate limits and exhaustion, while the victim works

| Attack or check | Result | Seen |
| --- | --- | --- |
| 6 seconds of requests without a pause, with two keys and made-up addresses | Held | {200: 399, 429: 14014}; victim: 24 queries, 0 failed, slowest 0.1 s ; server peak 43 MB |
| ...and the limit of the project holds | Held | {200: 399, 429: 14014} |
| 200 JSON bodies that never end (AUD-03) | Held | answers {429: 194, 400: 6}, 0 still open; victim: 202 queries, 0 failed, slowest 0.0 s ; server peak 46 MB |
| ...and all of them were ended | Held | 0 still open after a minute |
| 100 short bodies that never end | Held | answers {'400': 100}; victim: 90 queries, 0 failed, slowest 0.0 s ; server peak 46 MB |
| ...and all of them were ended | Held |  |
| 60 readers that never read | Held | closed after 8 s; victim: 35 queries, 0 failed, slowest 0.1 s ; server peak 215 MB |
| 200 readers of a small result that is large as JSON | Held | answers {'200': 100, '429': 100}; victim: 3 queries, 0 failed, slowest 0.1 s ; server peak 271 MB |
| ...and they do not use up the database connections | Held | {'200': 100, '429': 100} |
| a type that doubles in every step (AUD-04) | Held | RESULT_TOO_LARGE, 10 times, status answer 2762 bytes; victim: 13 queries, 0 failed, slowest 0.0 s ; server peak 127 MB |
| ...and its columns stay small | Held | 2762 |
| queries that never end or fill the memory | Held | {'QUERY_TIMED_OUT': 6}; victim: 2 queries, 0 failed, slowest 3.9 s ; server peak 127 MB |
| 4 seconds of 40 reports at once (AUD-07) | Held | {200: 272, 429: 48}; victim: 18 queries, 0 failed, slowest 0.0 s ; server peak 127 MB |
| 24 lists of 80 queries with 2 MB of SQL each (AUD-01) | Held | {200: 24}; victim: 22 queries, 0 failed, slowest 0.2 s ; server peak 200 MB |
| headers that never end, at the proxy | Held | closed after 10 s |
| the server was neither killed nor restarted | Held | false 0 |

## Containment: what a compromised worker or database password could do

| Attack or check | Result | Seen |
| --- | --- | --- |
| from the network of the workers | Held | reachable: ['s3-gateway:3128']; gateway: ['  HTTP/1.1 403 Forbidden', '  HTTP/1.1 403 Forbidden'] |
| secrets in a worker's environment | Held |  |
| a worker's container: read-only, no capabilities, no new privileges | Held | 10002:10001 |
| filling the disk with log lines (AUD-14) | Held | every log has a limit |
| changing history or rights with the service's database password | Held | ['ERROR:  permission denied for table audit_logs', 'ERROR:  permission denied for table audit_logs', 'ERROR:  permission denied for table audit_logs', 'ERROR:  must be owner of table audit_logs'] |
| rows without saying which project | Held | 0 |

## Blue team: detection

| Attack or check | Result | Seen |
| --- | --- | --- |
| alert AqsAccessProbing fires | Held |  |
| alert AqsKeyGuessing fires | Held |  |
| alert AqsPlacesTaken fires | Held |  |
| alert AqsQueueFull fires | Held |  |
| alert AqsRateLimited fires | Held |  |
| alert AqsSlowClients fires | Held |  |
| no alert about something that did not happen | Held | ['AqsAccessProbing', 'AqsKeyGuessing', 'AqsPlacesTaken', 'AqsQueueFull', 'AqsRateLimited', 'AqsSlowClients'] |
| the audit log has the refused SQL of the attacker's project | Held | 49 entries query.policy |
| the audit log of the victim has refused changes | Held | 458 entries, refused: {'query.policy': 2, 'project.set_limits': 1, 'key.create': 3, 'project.create': 2, 'key.rotate': 5, 'key.revoke': 4, 'dataset.grant': 1, 'dataset.upload': 1, 'dataset.restore': 1, 'dataset.delete':  |
| the access log names the project that was limited | Held | {'429 of project b': 14551, '429 of project a': 0} |
| the access log has the real source of guessed keys | Held | {'172.19.0.1': 277} |
| the access log names the key that tried forbidden things | Held | 15 lines |
| secrets, data or SQL in any log | Held | 6 MB of logs searched |

## Blue team: containment and recovery

| Attack or check | Result | Seen |
| --- | --- | --- |
| a leaked project key is revoked at once | Held | 401 after 0.01 s |
| its running query can be stopped by the administrator | Held | still RUNNING after the revocation, then cancelled |
| the audit log has the key's creation and revocation | Held |  |
| a leaked organization key is replaced (AUD-11) | Held | old key refused after 0.0 s |
| stopping all workers keeps the API and the queue | Held | the waiting query ran after the start |
| a new master key | Held | keys and data work; old SQL text is unreadable |
