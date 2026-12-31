#!/usr/bin/env python3
"""Closed-loop load test: N clients per project, each sends the next query when the last
one is done. Only the standard library.

  scripts/load_test.py --url http://127.0.0.1:8080 --org-key "$ORG_KEY" --clients 4 --seconds 20

Creates new projects, each with a generated data set. Prints one line per setting,
and exits with 1 if a query failed.
"""
import argparse, collections, json, random, statistics, sys, threading, time, urllib.error, urllib.request

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--url", default="http://127.0.0.1:8080")
p.add_argument("--org-key", required=True)
p.add_argument("--projects", type=int, default=2)
p.add_argument("--clients", default="1,2,4,8", help="clients per project; a comma-separated list runs each")
p.add_argument("--max-running", type=int, default=2, help="running limit per project")
p.add_argument("--rows", type=int, default=500_000)
p.add_argument("--seconds", type=float, default=12)
args = p.parse_args()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

MIX = [
    ("point", "SELECT * FROM events WHERE id = {}"),
    ("group", "SELECT category, count(*), sum(amount) FROM events GROUP BY category ORDER BY category"),
    ("top", "SELECT id, amount FROM events ORDER BY amount DESC LIMIT 100"),
]


def call(key, method, path, body=None, raw=None):
    data = raw if raw is not None else None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(args.url + path, data, {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, method=method)
    try:
        with opener.open(r, timeout=120) as f:
            return f.status, json.loads(f.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def project(n):
    status, v = call(args.org_key, "POST", "/v1/projects", {"name": f"load-{int(time.time())}-{n}"})
    assert status == 201, v
    limits = call(args.org_key, "GET", f"/v1/projects/{v['id']}/limits")[1]
    limits |= {"max_running": args.max_running, "max_queued": 1000, "requests_per_second": 10000, "request_burst": 10000}
    assert call(args.org_key, "PUT", f"/v1/projects/{v['id']}/limits", limits)[0] == 200
    key = v["admin_key"]
    rnd = random.Random(n)
    csv = "id,category,amount\n" + "".join(f"{i},c{rnd.randrange(50)},{rnd.random():.6f}\n" for i in range(args.rows))
    call(key, "POST", "/v1/datasets", {"name": "events"})
    assert call(key, "PUT", "/v1/datasets/events/files/e.csv", raw=csv.encode())[0] == 201
    v = call(key, "POST", "/v1/datasets/events/versions", {"wait_ms": 30000})[1]
    assert v["state"] == "READY", v
    return key


def measure(keys, clients):
    results, end = [], time.time() + args.seconds

    def client(key, seed):
        rnd = random.Random(seed)
        while time.time() < end:
            name, sql = rnd.choice(MIX)
            t = time.time()
            status, v = call(key, "POST", "/v1/queries", {"sql": sql.format(rnd.randrange(args.rows)), "wait_ms": 30000})
            ok = status == 200 and v["state"] == "SUCCEEDED"
            results.append((time.time() - t, ok, v.get("state") or v["error"]["code"]))

    threads = [threading.Thread(target=client, args=(k, i * 1000 + j)) for i, k in enumerate(keys) for j in range(clients)]
    started = time.time()
    [t.start() for t in threads]
    [t.join() for t in threads]
    took = time.time() - started
    good = sorted(1000 * r[0] for r in results if r[1])
    q = statistics.quantiles(good, n=100) if len(good) > 1 else [0] * 99
    bad = collections.Counter(r[2] for r in results if not r[1])
    print(f"| {len(threads)} | {len(good) / took:.1f} | {q[49]:.0f} | {q[94]:.0f} | {q[98]:.0f} | {100 * sum(bad.values()) / len(results):.1f}% {dict(bad) or ''} |", flush=True)
    return sum(bad.values())


keys = [project(n) for n in range(args.projects)]
print(f"{args.projects} projects, {args.max_running} running each, {args.rows} rows each\n")
print("| Clients | Queries/s | p50 ms | p95 ms | p99 ms | Errors |\n| --- | --- | --- | --- | --- | --- |")
failed = sum(measure(keys, n) for n in map(int, args.clients.split(",")))
sys.exit(1 if failed else 0)
