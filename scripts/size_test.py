#!/usr/bin/env python3
"""Measures the shipped Compose deployment with large data: loading CSV and Parquet, a set
of typical queries from cold and warm workers, and several clients at once.

  scripts/size_test.py --rows 1,10,50       # millions; needs Docker, aqs:local and `pip install duckdb`

Generates the data, and works out every answer with DuckDB on the local files, so answers
are checked as well as timed. Runs in its own Compose project (aqs-size) and removes it
afterwards. Run it as root: a cold query starts with a new worker and an empty page cache,
and the memory and spill files of workers are read from the host. 50 million rows need
about 20 GB of disk. Exits with 1 if an answer is wrong or a query fails.
"""
import argparse, json, os, pathlib, random, statistics, subprocess, sys, tempfile, threading, time
import urllib.error, urllib.request

import duckdb

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--rows", default="1,10,50", help="millions of rows; a comma-separated list runs each")
p.add_argument("--workers", type=int, default=2)
p.add_argument("--worker-mb", type=int, default=2048)
p.add_argument("--worker-cpus", type=int, default=2)
p.add_argument("--clients", default="1,2,4,8", help="clients of the one project, which may run two queries at a time")
p.add_argument("--seconds", type=float, default=20, help="for each number of clients")
p.add_argument("--port", default="18083")
args = p.parse_args()

ROOT = pathlib.Path(__file__).resolve().parent.parent
URL = f"http://127.0.0.1:{args.port}"
FILE_ROWS = 10_000_000
EVENTS = """SELECT range AS id, TIMESTAMP '2024-01-01' + to_microseconds(range * (86400000000000 // {n})) AS ts,
  (hash(range * 7) % {customers})::INTEGER AS customer, 'c' || hash(range * 11) % 50 AS category,
  (hash(range * 13) % 1000000 / 100)::DECIMAL(10, 2) AS amount, left(md5(range::VARCHAR), 16) AS note FROM range({a}, {b})"""
QUERIES = {
    "count": "SELECT count(*) FROM events",
    "point, by the sorted id": "SELECT * FROM events WHERE id = {id}",
    "one day of 1,000, sorted": "SELECT count(*), sum(amount) FROM events WHERE ts >= '2025-03-01' AND ts < '2025-03-02'",
    "one customer, not sorted": "SELECT count(*), sum(amount) FROM events WHERE customer = {customer}",
    "sum by 50 categories": "SELECT category, count(*), sum(amount) FROM events GROUP BY category ORDER BY category",
    "top 10 of all customers": "SELECT customer, sum(amount) AS s FROM events GROUP BY customer ORDER BY s DESC, customer LIMIT 10",
    "count distinct": "SELECT count(DISTINCT customer) FROM events",
    "search in text": "SELECT count(*) FROM events WHERE note LIKE '%beef%'",
    "join with customers": "SELECT region, count(*), sum(amount) FROM events JOIN customers USING (customer) GROUP BY region ORDER BY region",
    "largest 100": "SELECT id, amount FROM events ORDER BY amount DESC, id LIMIT 100",
    "sort everything": "SELECT max(r), sum(CASE WHEN r % 1000 = 0 THEN id END)::VARCHAR FROM (SELECT id, row_number() OVER (ORDER BY note, id) AS r FROM events)",
}
LIGHT = ["point, by the sorted id", "one day of 1,000, sorted", "sum by 50 categories"]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
tmp = tempfile.TemporaryDirectory(prefix="aqs-size-")
env_file = pathlib.Path(tmp.name, "env")
subprocess.run([ROOT / "deploy/make-env.sh", env_file], check=True)
with env_file.open("a") as f:
    f.write(f"AQS_BIND=127.0.0.1:{args.port}\nWORKERS={args.workers}\nWORKER_MEMORY_MB={args.worker_mb}\nWORKER_CPUS={args.worker_cpus}\n")
COMPOSE = ["docker", "compose", "-p", "aqs-size", "--env-file", str(env_file), "-f", str(ROOT / "compose.yaml")]
problems = []


def sh(*cmd, check=True):
    r = subprocess.run(cmd, text=True, capture_output=True)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd[-6:])}: {r.stderr[-500:]}")
    return r.stdout.strip()


def dc(*cmd, check=True):
    return sh(*COMPOSE, *cmd, check=check)


def api(key, method, path, body=None, file=None):
    headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    if file:
        headers["Content-Length"] = str(file.stat().st_size)
    data = file.open("rb") if file else None if body is None else json.dumps(body).encode()
    try:
        with opener.open(urllib.request.Request(URL + path, data, headers, method=method), timeout=3600) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def need(status, v, *expected):
    if status not in expected:
        raise RuntimeError(f"{status}: {v}")
    return v


def project(name):
    v = need(*api(org, "POST", "/v1/projects", {"name": name}), 201)
    path = f"/v1/projects/{v['id']}/limits"
    limits = need(*api(org, "GET", path), 200) | {"requests_per_second": 10000, "request_burst": 10000}
    need(*api(org, "PUT", path, limits), 200)
    return v["admin_key"]


def query(key, sql):
    """The finished query and the seconds it took, as a client sees it."""
    t = time.time()
    v = need(*api(key, "POST", "/v1/queries", {"sql": sql, "wait_ms": 30000, "timeout_ms": 600_000}), 200, 202)
    while v["state"] in ("QUEUED", "RUNNING", "FINALIZING"):
        time.sleep(0.1)
        v = need(*api(key, "GET", f"/v1/queries/{v['id']}"), 200)
    took = time.time() - t
    if v["state"] == "SUCCEEDED" and not v.get("page"):
        v["page"] = need(*api(key, "GET", f"/v1/queries/{v['id']}/results"), 200)
    return v, took


class Usage(threading.Thread):
    """Highest memory and spill of one worker, seen every quarter of a second."""

    def __init__(self):
        super().__init__(daemon=True)
        self.mb = self.spill_mb = 0
        self.done = threading.Event()
        self.workers = []
        for c in dc("ps", "-q", "worker").split():
            mounts = json.loads(sh("docker", "inspect", c, "--format", "{{json .Mounts}}"))
            self.workers.append((c, next(m["Source"] for m in mounts if m["Destination"] == "/spill")))

    def run(self):
        while not self.done.wait(0.25):
            memory = dict.fromkeys((c for c, _ in self.workers), 0)
            for proc in pathlib.Path("/proc").glob("[0-9]*"):  # the engine is replaced now and then
                try:
                    container = next((c for c in memory if c in (proc / "cgroup").read_text()), None)
                    if container:  # without the page cache, which is not what kills a worker
                        kb = next(line.split()[1] for line in open(proc / "status") if line.startswith("RssAnon:"))
                        memory[container] += int(kb) / 1024
                except (OSError, StopIteration):
                    pass
            self.mb = max(self.mb, *memory.values())
            for _, spill in self.workers:
                size = 0
                for d, _, names in os.walk(spill):
                    for name in names:
                        try:
                            size += os.stat(os.path.join(d, name)).st_blocks * 512
                        except OSError:
                            pass
                self.spill_mb = max(self.spill_mb, size / 1048576)

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *_):
        self.done.set()
        self.join()


def cold():
    """New workers and an empty page cache. Another project proves that they are connected."""
    dc("restart", "-t", "1", "worker")
    sh("sync")
    try:
        pathlib.Path("/proc/sys/vm/drop_caches").write_text("3")
    except OSError:
        pass
    query(other, "SELECT 1")
    time.sleep(1.5)  # for the other workers


def plain(rows):
    return [[None if x is None else str(x) for x in r] for r in rows]


def load(key, dataset, files):
    need(*api(key, "POST", "/v1/datasets", {"name": dataset}), 201)
    t = time.time()
    for f in files:
        need(*api(key, "PUT", f"/v1/datasets/{dataset}/files/{f.name}", file=f), 201)
    uploaded = time.time() - t
    with Usage() as u:
        t = time.time()
        v = need(*api(key, "POST", f"/v1/datasets/{dataset}/versions", {"wait_ms": 30000}), 200, 202)
        while v["state"] == "PENDING":
            time.sleep(0.25)
            v = need(*api(key, "GET", f"/v1/datasets/{dataset}/versions/{v['version']}"), 200)
        ready = time.time() - t
    if v["state"] != "READY":
        raise RuntimeError(f"{dataset}: {v}")
    return uploaded, ready, v, u


def run(millions):
    n = int(millions * 1_000_000)
    customers = n // 20
    folder = pathlib.Path(tmp.name, f"{n}")
    folder.mkdir()
    db = duckdb.connect()
    db.execute(f"SET memory_limit = '6GB'; SET temp_directory = '{folder}/spill'")
    parts = [(a, min(a + FILE_ROWS, n)) for a in range(0, n, FILE_ROWS)]
    for i, (a, b) in enumerate(parts):
        select = EVENTS.format(n=n, customers=customers, a=a, b=b)
        db.execute(f"COPY ({select}) TO '{folder}/e{i}.parquet' (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 500000)")
        db.execute(f"COPY (FROM '{folder}/e{i}.parquet') TO '{folder}/e{i}.csv'")
    db.execute(f"COPY (SELECT range::INTEGER AS customer, 'r' || range % 7 AS region FROM range({customers})) TO '{folder}/customers.parquet'")
    db.execute(f"CREATE VIEW events AS FROM '{folder}/e*.parquet'; CREATE VIEW customers AS FROM '{folder}/customers.parquet'")
    fill = {"id": n * 2 // 3, "customer": customers // 3}
    answers = {k: plain(db.execute(q.format(**fill)).fetchall()) for k, q in QUERIES.items()}
    # Amounts from CSV are read as DOUBLE, whose sum depends on the order.
    whole = "SELECT count(*), sum(id)::VARCHAR, sum(amount::DECIMAL(10, 2))::VARCHAR, min(ts)::VARCHAR, max(note) FROM {}"
    total = plain(db.execute(whole.format("events")).fetchall())
    db.close()

    key = project(f"size{n}")
    print(f"\n## {millions:g} million rows\n\n| Load | File size | Upload s | Until ready s | Stored | Worker memory | Spill |\n| --- | --- | --- | --- | --- | --- | --- |")
    for kind, dataset in (("csv", "from_csv"), ("parquet", "events")):
        files = sorted(folder.glob(f"e*.{kind}"))
        size = sum(f.stat().st_size for f in files) / 1e6
        uploaded, ready, v, u = load(key, dataset, files)
        print(f"| {kind.upper()}, {len(files)} files | {size:,.0f} MB | {uploaded:.1f} | {ready:.1f} | {v['byte_count'] / 1e6:,.0f} MB | {u.mb:.0f} MB | {u.spill_mb:.0f} MB |", flush=True)
        if v["row_count"] != n:
            problems.append(f"{dataset} has {v['row_count']} rows, not {n}")
        if v["warnings"]:
            print(f"\nWarnings for {dataset}: {v['warnings']}\n")
        [f.unlink() for f in files]
    load(key, "customers", [folder / "customers.parquet"])
    got = query(key, whole.format("from_csv"))[0]
    if got["state"] != "SUCCEEDED" or plain(got["page"]["rows"]) != total:
        problems.append(f"{n} rows from CSV: {got.get('error') or got['page']['rows']}, expected {total}")
    need(*api(key, "DELETE", "/v1/datasets/from_csv"), 204)

    print("\n| Query | Cold s | Warm s | Worker memory | Spill |\n| --- | --- | --- | --- | --- |")
    for name, sql in QUERIES.items():
        sql = sql.format(**fill)
        cold()
        with Usage() as u:
            results = [query(key, sql) for _ in range(4)]
        for v, _ in results:
            if v["state"] != "SUCCEEDED":
                problems.append(f"{n} rows, {name}: {v['error']}")
            elif plain(v["page"]["rows"]) != plain(normal(v, answers[name])):
                problems.append(f"{n} rows, {name}: {v['page']['rows'][:3]}, expected {answers[name][:3]}")
        failed = next((v["error"]["code"] for v, _ in results if v["state"] != "SUCCEEDED"), None)
        times = f"{results[0][1]:.2f} | {statistics.median(t for _, t in results[1:]):.2f}" if not failed else f"{failed} |"
        print(f"| {name} | {times} | {u.mb:.0f} MB | {u.spill_mb:.0f} MB |", flush=True)

    t = time.time()
    v, first = query(key, "SELECT id, amount, note FROM events LIMIT 1000000")
    rows, page = 0, v.get("page")
    while page:
        rows += len(page["rows"])
        page = need(*api(key, "GET", f"/v1/queries/{v['id']}/results?cursor={page['next_cursor']}"), 200) if page["next_cursor"] else None
    if rows != 1_000_000:
        problems.append(f"{n} rows, result of a million rows: {rows}, {v.get('error')}")
    print(f"\nA result of 1 million rows: ready after {first:.1f} s, all pages read after {time.time() - t:.1f} s")

    print("\n| Clients, light queries | Queries/s | p50 s | p95 s |\n| --- | --- | --- | --- |")
    for clients in map(int, args.clients.split(",")):
        times, end = [], time.time() + args.seconds

        def client(seed):
            r = random.Random(seed)
            while time.time() < end:
                v, took = query(key, QUERIES[r.choice(LIGHT)].format(id=r.randrange(n), customer=0))
                times.append(took)
                if v["state"] != "SUCCEEDED":
                    problems.append(f"{n} rows, {clients} clients: {v['error']}")

        threads = [threading.Thread(target=client, args=(i,)) for i in range(clients)]
        started = time.time()
        [t.start() for t in threads]
        [t.join() for t in threads]
        print(f"| {clients} | {len(times) / (time.time() - started):.1f} | {statistics.median(times):.2f} | {sorted(times)[int(len(times) * 0.95)]:.2f} |", flush=True)


def normal(v, expected):
    """The API writes timestamps in its own way."""
    stamps = [i for i, c in enumerate(v["page"]["columns"]) if c["type"].startswith("TIMESTAMP")]
    return [[str(got[i]) if i in stamps and str(got[i])[:19].replace("T", " ") == x[:19] else x for i, x in enumerate(r)]
            for r, got in zip(expected, v["page"]["rows"])] if stamps else expected


try:
    dc("up", "-d", "--no-build", "--wait", "--quiet-pull")
    org = dc("exec", "-T", "server", "/usr/local/bin/aqs", "bootstrap", "--organization", "size").splitlines()[-1]
    other = project("other")
    print(f"{args.workers} workers with {args.worker_cpus} CPUs and {args.worker_mb} MB each, {os.cpu_count()} cores")
    for millions in map(float, args.rows.split(",")):
        run(millions)
except BaseException:
    print(dc("logs", "--tail", "15", "server", "worker", check=False), file=sys.stderr)
    raise
finally:
    dc("down", "-v", "--remove-orphans", check=False)

if problems:
    print(f"\n{len(problems)} problems, the first are:\n" + "\n".join(problems[:20]))
    sys.exit(1)
print("\nEvery answer was right")
