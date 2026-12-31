#!/usr/bin/env python3
"""Runs the shipped Compose deployment under mixed load for hours, and looks for what short
tests cannot show: memory, open files and storage that keep growing, and stuck work.

  scripts/soak_test.py --hours 6                        # needs Docker and the image aqs:local
  scripts/soak_test.py --hours 1 --chaos-minutes 5      # also kills and freezes services

Runs in its own Compose project (aqs-soak) and removes it afterwards. Retention is set to
minutes, so that clean-up has to keep pace. Every answer is checked, and at the end that no
stored object was forgotten. With --long-projects, some projects do nothing but keep long
queries running and waiting, and the others must still get their turn. Growth is judged from 45 minutes on. Run it as root to see open
files and exact memory. Prints a sample a minute, also to --samples, and exits with 1 if
something is wrong. Memory is judged only without chaos, because a restarted process starts
from nothing.
"""
import argparse, collections, concurrent.futures, json, os, pathlib, random, statistics, subprocess, sys, tempfile, threading, time
import urllib.error, urllib.request

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--hours", type=float, default=6)
p.add_argument("--clients", type=int, default=4)
p.add_argument("--workers", type=int, default=3)
p.add_argument("--long-projects", type=int, default=0, help="more projects, which send only long queries, four at a time")
p.add_argument("--max-wait-seconds", type=float, default=30, help="longest time a query of --clients may wait for a worker")
p.add_argument("--chaos-minutes", type=float, default=0, help="time between injected failures; 0 for none")
p.add_argument("--sample-seconds", type=float, default=60)
p.add_argument("--samples", default="soak-samples.csv")
p.add_argument("--seed", type=int, default=1)
p.add_argument("--port", default="18082")
args = p.parse_args()

ROOT = pathlib.Path(__file__).resolve().parent.parent
URL = f"http://127.0.0.1:{args.port}"
ROWS = 50_000
LONG_ANSWER = {}
tmp = tempfile.TemporaryDirectory()
env_file, override = pathlib.Path(tmp.name, "env"), pathlib.Path(tmp.name, "soak.json")
subprocess.run([ROOT / "deploy/make-env.sh", env_file], check=True)
with env_file.open("a") as f:
    f.write(f"AQS_BIND=127.0.0.1:{args.port}\nWORKERS={args.workers}\nWORKER_MEMORY_MB=768\nWORKER_CPUS=1\nWORKER_SPILL_MB=500\n")
override.write_text(json.dumps({"services": {"server": {"environment": {
    "AQS_RESULTS__TTL_SECS": "300", "AQS_RETENTION__SQL_TEXT_SECS": "300", "AQS_RETENTION__DATASET_GRACE_SECS": "120", "AQS_RETENTION__REPLACED_VERSIONS_SECS": "120",
    "AQS_RETENTION__SWEEP_EVERY_SECS": "10", "AQS_LOG": "warn"}}}}))
COMPOSE = ["docker", "compose", "-p", "aqs-soak", "--env-file", str(env_file), "-f", str(ROOT / "compose.yaml"), "-f", str(override)]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
stop = threading.Event()
lock = threading.Lock()
problems, outcomes, disturbed_until = [], collections.Counter(), 0.0
disturbances = []  # start and end of each injected failure


def sh(*cmd, check=True):
    r = subprocess.run(cmd, text=True, capture_output=True)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[-6:])}: {r.stderr[-500:]}")
    return r.stdout.strip()


def dc(*cmd, check=True):
    return sh(*COMPOSE, *cmd, check=check)


def sql(q):
    return dc("exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "aqs", "-Atc", q)


def api(key, method, path, body=None, raw=None):
    data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(URL + path, data, {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, method=method)
    try:
        with opener.open(req, timeout=120) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


class Unexpected(Exception):
    pass


class WrongAnswer(Exception):
    """Never excused by an injected failure."""


def expect(condition, what, error=Unexpected):
    if not condition:
        raise error(str(what)[:600])


class Client(threading.Thread):
    """One project and its own data; checks everything it is told."""

    def __init__(self, org, n):
        super().__init__(daemon=True)
        self.n, self.r, self.generation, self.uploads = n, random.Random(args.seed * 1000 + n), 0, 0
        status, v = api(org, "POST", "/v1/projects", {"name": f"soak{n}"})
        expect(status == 201, v)
        self.key, self.limits = v["admin_key"], f"/v1/projects/{v['id']}/limits"
        limits = api(org, "GET", self.limits)[1] | {"requests_per_second": 1000, "request_burst": 1000}
        expect(api(org, "PUT", self.limits, limits)[0] == 200, "limits")
        expect(api(self.key, "POST", "/v1/datasets", {"name": "t"})[0] == 201, "dataset")
        self.load()

    def query(self, sql, **more):
        status, v = api(self.key, "POST", "/v1/queries", {"sql": sql, "wait_ms": 30000} | more)
        expect(status in (200, 202), v)
        return v

    def rows(self, sql):
        v = self.query(sql)
        expect(v["state"] == "SUCCEEDED", (sql, v))
        return v["page"]["rows"]

    def commit(self, dataset, mode="replace"):
        status, v = api(self.key, "POST", f"/v1/datasets/{dataset}/versions", {"mode": mode, "wait_ms": 30000})
        expect(status == 200 and v["state"] == "READY", v)

    def load(self):
        """A new version. If the outcome of a commit is unknown, either version may be read."""
        g = self.generation + 1
        if g % 10 == 0:
            expect(api(self.key, "DELETE", "/v1/datasets/t")[0] in (204, 404), "delete")
            expect(api(self.key, "POST", "/v1/datasets", {"name": "t"})[0] == 201, "dataset")
        body = "id,g,text\n" + "".join(f"{i},{g},text {i * g % 1000}\n" for i in range(ROWS))
        expect(api(self.key, "PUT", "/v1/datasets/t/files/t.csv", raw=body.encode())[0] == 201, "upload")
        self.possible = {self.generation, g}
        self.commit("t")
        self.generation, self.possible = g, {g}

    def aggregate(self):
        n, low, high, total = self.rows("SELECT count(*)::INTEGER, min(g)::INTEGER, max(g)::INTEGER, sum(id)::VARCHAR FROM t")[0]
        expect(n == ROWS and low == high and low in self.possible and total == str(ROWS * (ROWS - 1) // 2), (n, low, high, total, self.possible), WrongAnswer)

    def point(self):
        i = self.r.randrange(ROWS)
        expect(self.rows(f"SELECT id::INTEGER FROM t WHERE id = {i}") == [[i]], f"point {i}", WrongAnswer)

    def spill(self):
        v = self.query("SELECT count(*)::INTEGER FROM (SELECT md5(range::VARCHAR) h FROM range(6000000) ORDER BY h)")
        expect(v["state"] == "SUCCEEDED" or v["error"]["code"] == "QUERY_OUT_OF_MEMORY", v)

    def pages(self):
        n = self.r.randrange(200_000, 600_000)
        v = self.query(f"SELECT range::INTEGER AS i, md5(range::VARCHAR) AS h FROM range({n})")
        expect(v["state"] == "SUCCEEDED" and v["result"]["row_count"] == n, v)
        cursor, seen = "", 0
        for _ in range(5):
            status, page = api(self.key, "GET", f"/v1/queries/{v['id']}/results?limit=20000{cursor}")
            expect(status == 200, page)
            expect([r[0] for r in page["rows"]] == list(range(seen, seen + page["row_count"])), f"rows from {seen}", WrongAnswer)
            seen += page["row_count"]
            cursor = f"&cursor={page['next_cursor']}"

    def cancel(self):
        v = self.query("SELECT count(*) FROM range(100000000) a, range(100000) b WHERE a.range * b.range = 7", wait_ms=0)
        time.sleep(self.r.random())
        status, c = api(self.key, "POST", f"/v1/queries/{v['id']}/cancel", {})
        expect(status == 202 or c.get("outcome") == "cancelled", c)  # running, or still waiting
        end = time.time() + 15
        while v["state"] in ("QUEUED", "RUNNING", "FINALIZING"):
            expect(time.time() < end, f"not cancelled: {v}")
            time.sleep(0.1)
            v = api(self.key, "GET", f"/v1/queries/{v['id']}")[1]
        expect(v["state"] == "CANCELLED", v)

    def burst(self):
        """More queries at once than may run, so that the project has to wait for its turns."""
        ids = [self.r.randrange(ROWS) for _ in range(12)]
        with concurrent.futures.ThreadPoolExecutor(len(ids)) as pool:
            found = list(pool.map(lambda i: self.rows(f"SELECT id::INTEGER FROM t WHERE id = {i}"), ids))
        expect(found == [[[i]] for i in ids], f"burst {ids}: {found}", WrongAnswer)

    def long(self):
        v = self.query("SELECT max(md5(range::VARCHAR)) FROM range(25000000)")
        while v["state"] in ("QUEUED", "RUNNING", "FINALIZING"):  # until its time limit of a minute
            time.sleep(0.5)
            v = api(self.key, "GET", f"/v1/queries/{v['id']}")[1]
        expect(v["state"] == "SUCCEEDED", v)
        rows = api(self.key, "GET", f"/v1/queries/{v['id']}/results")[1]["rows"]
        expect(rows == LONG_ANSWER.setdefault("rows", rows), rows, WrongAnswer)

    def out_of_memory(self):
        v = self.query("SELECT max(length(repeat(range::VARCHAR, 900000000))) FROM range(3)")
        expect(v["state"] == "FAILED" and v["error"]["code"] == "QUERY_OUT_OF_MEMORY", v)

    def refused(self):
        expect(self.query("SELECT * FROM duckdb_views")["error"]["code"] == "SQL_NOT_ALLOWED", "policy")
        expect(self.query("SELECT * FROM t WHERE nope")["error"]["code"] == "SQL_ERROR", "bad SQL")

    def datasets(self):
        """Datasets that come and go, once with a file that cannot be read."""
        self.uploads += 1
        name = f"d{self.n}_{self.uploads}"
        expect(api(self.key, "POST", "/v1/datasets", {"name": name})[0] == 201, name)
        expect(api(self.key, "PUT", f"/v1/datasets/{name}/files/x.parquet", raw=self.r.randbytes(200_000))[0] == 201, name)
        v = api(self.key, "POST", f"/v1/datasets/{name}/versions", {"wait_ms": 30000})[1]
        expect(v["state"] == "FAILED" and v["error_code"] == "INVALID_DATA", v)
        expect(api(self.key, "PUT", f"/v1/datasets/{name}/files/x.csv", raw=b"a\n1\n2\n")[0] == 201, name)
        expect(api(self.key, "DELETE", f"/v1/datasets/{name}/files/x.parquet")[0] in (204, 404), name)
        expect(api(self.key, "DELETE", f"/v1/datasets/{name}")[0] == 204, name)

    def versions(self):
        """A dataset that grows, goes back to its first version and grows again."""
        self.uploads += 1
        name = f"v{self.n}_{self.uploads}"
        expect(api(self.key, "POST", "/v1/datasets", {"name": name})[0] == 201, name)
        rows = {}
        for version, base, count in ((1, 0, 10), (2, 1, 100), (0, 1, 0), (3, 1, 1000)):
            if version == 0:
                status, v = api(self.key, "POST", f"/v1/datasets/{name}/versions/1/restore", {})
                expect(status == 200 and v["version"] == 1, v)
                version = 1
            else:
                body = "id\n" + "1\n" * count
                expect(api(self.key, "PUT", f"/v1/datasets/{name}/files/{version}.csv", raw=body.encode())[0] == 201, name)
                self.commit(name, "append")
                rows[version] = rows.get(base, 0) + count
            found = self.rows(f"SELECT count(*)::INTEGER FROM {name}")
            expect(found == [[rows[version]]], (name, version, found, rows), WrongAnswer)
        expect(api(self.key, "DELETE", f"/v1/datasets/{name}")[0] == 204, name)

    def keys(self):
        status, v = api(self.key, "POST", "/v1/keys", {"name": "k", "role": "reader"})
        expect(status == 201, v)
        expect(api(v["key"] if "key" in v else v["secret"], "GET", "/v1/datasets")[0] == 200, "new key")
        expect(api(self.key, "DELETE", f"/v1/keys/{v['id']}")[0] == 204, "revoke")

    def run(self):
        if self.n >= args.clients:
            more = [threading.Thread(target=self.work, args=([(self.long, 1)],), daemon=True) for _ in range(3)]
            [t.start() for t in more]
            self.work([(self.long, 1)])
            return [t.join() for t in more]
        self.work([(self.point, 30), (self.aggregate, 30), (self.burst, 10), (self.pages, 8), (self.refused, 6), (self.cancel, 5), (self.load, 3),
                   (self.datasets, 3), (self.versions, 3), (self.keys, 3), (self.spill, 2), (self.out_of_memory, 1)])

    def work(self, mix):
        while not stop.is_set():
            step = self.r.choices([m[0] for m in mix], [m[1] for m in mix])[0]
            started = time.time()
            try:
                step()
                outcome = "ok"
            except Exception as e:  # whatever a client can see
                excused = started < disturbed_until and not isinstance(e, WrongAnswer)
                outcome = "disturbed" if excused else "failed"
                if not excused:
                    with lock:
                        problems.append(f"{time.strftime('%H:%M:%S')} client {self.n} {step.__name__}: {type(e).__name__} {e}")
                    print(problems[-1], flush=True)
                time.sleep(1)
            with lock:
                outcomes[step.__name__, outcome] += 1


def chaos():
    r = random.Random(args.seed)

    def worker():
        sh("docker", "kill", r.choice(dc("ps", "-q", "worker").split()))

    def server():
        sh("docker", "kill", dc("ps", "-q", "server"))

    def frozen(service):
        sh("docker", "pause", dc("ps", "-q", service))
        time.sleep(r.uniform(2, 20))
        sh("docker", "unpause", dc("ps", "-q", service))

    actions = [("kill a worker", worker), ("kill the server", server), ("freeze PostgreSQL", lambda: frozen("postgres")),
               ("freeze storage", lambda: frozen("storage")), ("restart storage", lambda: dc("restart", "storage")),
               ("restart PostgreSQL", lambda: dc("restart", "postgres"))]
    global disturbed_until
    todo = []
    while not stop.wait(args.chaos_minutes * 60):
        todo = todo or r.sample(actions, len(actions))  # each once before any comes again
        name, action = todo.pop()
        print(f"{time.strftime('%H:%M:%S')} chaos: {name}", flush=True)
        disturbed_until, began = float("inf"), time.time()
        action()
        dc("up", "-d", "--no-build", "--wait", check=False)  # `docker kill` counts as a manual stop
        disturbed_until = time.time() + 45
        disturbances.append((began, disturbed_until))


def sample():
    row = {}
    for c in json.loads("[" + ",".join(dc("ps", "--format", "json").splitlines()) + "]"):
        rss = files = 0
        for line in sh("docker", "top", c["ID"], "-o", "pid,rss", check=False).splitlines()[1:]:
            pid, kb = line.split()
            try:  # without counting shared memory once per process
                kb = next(l.split()[1] for l in open(f"/proc/{pid}/smaps_rollup") if l.startswith("Pss:"))
            except (OSError, StopIteration):
                pass
            rss += int(kb) / 1024
            try:
                files += len(os.listdir(f"/proc/{pid}/fd"))
            except OSError:  # not root, or not on this host
                pass
        # Workers replace their engine all the time, so they are watched as a group.
        row[f"{c['Service']} MB"] = row.get(f"{c['Service']} MB", 0) + rss
        row[f"{c['Service']} files"] = row.get(f"{c['Service']} files", 0) + files
    # du complains about files that are deleted while it counts, but still prints the total.
    row["objects MB"] = int(dc("exec", "-T", "storage", "du", "-sk", "/data", check=False).split()[0]) / 1024
    size, queries, late, opened, wait = sql("SELECT pg_database_size('aqs') / 1048576.0, (SELECT count(*) FROM queries),"
                             " (SELECT count(*) FROM query_results WHERE purged_at IS NULL AND expires_at < now() - interval '2 minutes')"
                             " + (SELECT count(*) FROM object_deletions WHERE delete_after < now() - interval '2 minutes'),"
                             " (SELECT count(*) FROM queries WHERE finished_at IS NULL AND deadline < now() - interval '1 minute'),"
                             " (SELECT coalesce(max(extract(epoch FROM coalesce(started_at, finished_at, now()) - created_at)), 0) FROM queries"
                             "  WHERE created_at > now() - interval '2 minutes')").split("|")
    return row | {"database MB": float(size), "queries": int(queries), "late": int(late), "stuck": int(opened), "longest wait s": float(wait)}


def waits():
    """How long each project's queries waited for a worker, over the whole run. Queries that
    never got one count with the time until they were given up."""
    calm = " AND ".join(["true"] + [f"NOT created_at BETWEEN to_timestamp({a - 60}) AND to_timestamp({b})" for a, b in disturbances])
    rows = sql("SELECT p.name, count(*), percentile_cont(ARRAY[0.5, 0.95, 0.99]) WITHIN GROUP (ORDER BY w), max(w) FROM"
               " (SELECT project_id, extract(epoch FROM coalesce(started_at, finished_at, now()) - created_at)::float8 w"
               f" FROM queries WHERE {calm}) q JOIN projects p ON p.id = q.project_id GROUP BY p.name ORDER BY p.name")
    print("\n| Project | Queries | Median wait s | p95 | p99 | Longest |\n| --- | --- | --- | --- | --- | --- |")
    worst = {}
    for name, n, quantiles, longest in (line.split("|") for line in rows.splitlines()):
        p50, p95, p99 = map(float, quantiles.strip("{}").split(","))
        kind = "long queries" if int(name.removeprefix("soak")) >= args.clients else "mixed"
        print(f"| {name}, {kind} | {n} | {p50:.2f} | {p95:.2f} | {p99:.2f} | {float(longest):.1f} |")
        if kind == "mixed":
            worst[name] = p95
            if float(longest) > args.max_wait_seconds:
                problems.append(f"a query of {name} waited {float(longest):.1f} s for a worker")
    # They all send the same mix, so none may wait much longer than the others.
    usual = statistics.median(worst.values())
    problems.extend(f"{k} waits longer than the others: p95 {v:.2f} s, usually {usual:.2f} s" for k, v in worst.items() if v > 2 * usual + 1)


def strays():
    """Stored objects that the database does not know, so that nothing will ever delete them."""
    known = set(sql("SELECT object_key FROM dataset_files UNION SELECT object_key FROM dataset_uploads"
                    " UNION SELECT object_key FROM object_deletions UNION SELECT c.prefix || '/q/' || r.query_id || '/'"
                    " FROM query_results r JOIN storage_connections c USING (project_id) WHERE r.manifest_key IS NOT NULL").splitlines())
    stored = dc("exec", "-T", "storage", "find", "/data/aqs", "-name", "xl.meta", check=False).splitlines()
    expect(stored, "cannot list the stored objects")
    keys = [f.removeprefix("/data/aqs/").removesuffix("/xl.meta") for f in stored]
    return [k for k in keys if k not in known and not any(k[: i + 1] in known for i, c in enumerate(k) if c == "/")], len(keys)


def judge(samples):
    """Compares the second quarter of the run with the last. The first is for warming up."""
    n = len(samples)
    if n < 12 or args.hours < 0.75:
        print("\nToo short to judge growth: caches and expiring results need 10 minutes to fill up.")
        return
    middle, end = samples[n // 4 : n // 2], samples[-(n // 4) :]
    print("\n| | Second quarter | Last quarter |\n| --- | --- | --- |")
    for k in samples[-1]:
        a, b = (statistics.median(s.get(k, 0) for s in part) for part in (middle, end))
        print(f"| {k} | {a:.0f} | {b:.0f} |")
        # The database keeps the history of queries, so it may grow. The rest must level off.
        grows = k.endswith(" MB") and k != "database MB" and b > 1.25 * a + 30 or k.endswith(" files") and b > 1.5 * a + 30
        if grows and (not args.chaos_minutes or k == "objects MB"):
            problems.append(f"{k} grows: {a:.0f} -> {b:.0f}")


try:
    dc("up", "-d", "--no-build", "--wait", "--quiet-pull")
    org = dc("exec", "-T", "server", "/usr/local/bin/aqs", "bootstrap", "--organization", "soak").splitlines()[-1]
    clients = [Client(org, n) for n in range(args.clients + args.long_projects)]
    end = time.time() + args.hours * 3600
    [c.start() for c in clients]
    if args.chaos_minutes:
        threading.Thread(target=chaos, daemon=True).start()
    samples, columns = [], None
    with open(args.samples, "w") as out:
        while time.time() < end:
            time.sleep(min(args.sample_seconds, max(0, end - time.time())))
            try:
                s = sample()
            except Exception as e:
                if time.time() > disturbed_until:
                    problems.append(f"no sample: {e}")
                continue
            samples.append(s)
            columns = columns or list(s)
            if len(samples) == 1:
                print("time," + ",".join(columns), file=out)
            print(time.strftime("%FT%T,") + ",".join(f"{s.get(c, 0):.0f}" for c in columns), file=out, flush=True)
            print(time.strftime("%H:%M:%S "), ", ".join(f"{k} {v:.0f}" for k, v in s.items() if "files" not in k), flush=True)
            if s["stuck"] or s["late"] and time.time() > disturbed_until + 120:
                problems.append(f"{s['stuck']} queries stuck, {s['late']} deletions late")
    stop.set()
    [c.join(180) for c in clients]
    problems += [f"client {c.n} hangs" for c in clients if c.is_alive()]
    time.sleep(90)  # longer than any query may take now, and than write_grace_secs with a clean-up run
    last = sample()
    if last["stuck"] or last["late"]:
        problems.append(f"at the end: {last}")
    unknown, stored = strays()
    print(f"\n{len(unknown)} of {stored} stored objects are unknown to the database")
    if unknown:
        problems.append(f"{len(unknown)} stray objects, such as {unknown[:3]}")
    judge(samples)
    waits()
    print("\n| Step | ok | disturbed | failed |\n| --- | --- | --- | --- |")
    for step in sorted({k[0] for k in outcomes}):
        print(f"| {step} | " + " | ".join(str(outcomes[step, o]) for o in ("ok", "disturbed", "failed")) + " |")
    errors = collections.Counter()
    for line in dc("logs", "--no-log-prefix", "server", "worker").splitlines():
        if '"level":"ERROR"' in line:
            e = json.loads(line)
            errors[e["message"]] += 1
    print("\nErrors in the logs:", dict(errors) or "none")
    restarts = {c["Name"]: n for c in json.loads("[" + ",".join(dc("ps", "--format", "json").splitlines()) + "]")
                if (n := int(sh("docker", "inspect", c["ID"], "--format", "{{.RestartCount}}")))}
    print("Containers that restarted:", restarts or "none")
    if restarts and not args.chaos_minutes:
        problems.append(f"containers restarted: {restarts}")
    if errors and not args.chaos_minutes:
        problems.append(f"errors in the logs: {dict(errors)}")
except BaseException:
    print(dc("logs", "--tail", "15", "server", "worker", check=False), file=sys.stderr)
    raise
finally:
    stop.set()
    dc("down", "-v", "--remove-orphans", check=False)

if problems:
    print(f"\n{len(problems)} problems, the first are:\n" + "\n".join(problems[:20]))
    sys.exit(1)
print("\nsoak test passed")
