#!/usr/bin/env python3
"""Tests the shipped Compose deployment: needs Docker and the image aqs:local.

Runs in its own Compose project (aqs-deploytest) and removes it afterwards. Covers what
only containers can show: kernel memory limits, networks, privileges, backup and restore.
"""
import json, os, pathlib, subprocess, sys, tempfile, time, urllib.error, urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
PORT = os.environ.get("AQS_TEST_PORT", "18080")
URL = f"http://127.0.0.1:{PORT}"
env_file = tempfile.NamedTemporaryFile("w", suffix=".env")
env_file.write(subprocess.check_output([ROOT / "deploy/make-env.sh"], text=True)
               + f"AQS_BIND=127.0.0.1:{PORT}\nWORKERS=3\nWORKER_MEMORY_MB=512\nWORKER_CPUS=1\nWORKER_SPILL_MB=500\n")
env_file.flush()
ARGS = ["-p", "aqs-deploytest", "--env-file", env_file.name]
os.environ["AQS_COMPOSE_ARGS"] = " ".join(ARGS)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def dc(*args, **kw):
    kw.setdefault("check", True)
    return subprocess.run(["docker", "compose", *ARGS, *args], cwd=ROOT, text=True, stdout=subprocess.PIPE, **kw).stdout


def docker(*args, check=True):
    return subprocess.run(["docker", *args], text=True, capture_output=True, check=check)


def api(key, method, path, body=None, raw=None):
    data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(URL + path, data, {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, method=method)
    try:
        with opener.open(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def query(key, sql, wait=30000):
    status, q = api(key, "POST", "/v1/queries", {"sql": sql, "wait_ms": wait})
    assert status in (200, 202), (status, q)
    return q


def final(key, qid, limit=60):
    end = time.time() + limit
    while time.time() < end:
        q = api(key, "GET", f"/v1/queries/{qid}")[1]
        if q["state"] not in ("QUEUED", "RUNNING", "FINALIZING"):
            return q
        time.sleep(0.1)
    raise AssertionError(f"not finished: {q}")


def step(name):
    print(f"-- {name}", flush=True)


def run():
    step("start")
    dc("up", "-d", "--no-build", "--wait", "--quiet-pull")
    org = dc("exec", "-T", "server", "/usr/local/bin/aqs", "bootstrap", "--organization", "test", stderr=subprocess.DEVNULL).strip()
    a, b = (api(org, "POST", "/v1/projects", {"name": n})[1]["admin_key"] for n in "ab")
    assert api(a, "POST", "/v1/datasets", {"name": "t"})[0] == 201
    rows = "".join(f"{i},name{i}\n" for i in range(50000))
    assert api(a, "PUT", "/v1/datasets/t/files/t.csv", raw=("id,name\n" + rows).encode())[0] == 201
    status, v = api(a, "POST", "/v1/datasets/t/versions", {"wait_ms": 30000})
    assert v["state"] == "READY", v
    count = "SELECT count(*)::INTEGER, sum(id)::VARCHAR FROM t"
    assert query(a, count)["page"]["rows"] == [[50000, "1249975000"]]

    step("containers have no privileges")
    workers = dc("ps", "-q", "worker").split()
    assert len(workers) == 3
    for c in workers + dc("ps", "-q", "server").split():
        i = json.loads(docker("inspect", c).stdout)[0]
        h = i["HostConfig"]
        assert h["ReadonlyRootfs"] and h["CapDrop"] == ["ALL"] and not h["Privileged"], h
        assert i["Config"]["User"].split(":")[0] not in ("", "0", "root")
        assert "no-new-privileges:true" in h["SecurityOpt"]
        assert not any("docker.sock" in m["Source"] for m in i["Mounts"])
    secrets = json.loads(docker("inspect", workers[0]).stdout)[0]["Config"]["Env"]
    assert not any(w in e for e in secrets for w in ("KEY", "SECRET", "PASSWORD", "DATABASE")), secrets

    step("workers reach object storage and nothing else")
    def reach(host, port):
        probe = docker("run", "--rm", "--network", f"container:{workers[0]}", "alpine", "nc", "-z", "-w", "3", host, str(port), check=False)
        return probe.returncode == 0
    def address(service, network):
        i = json.loads(docker("inspect", dc("ps", "-q", service).strip()).stdout)[0]
        return i["NetworkSettings"]["Networks"][f"aqs-deploytest_{network}"]["IPAddress"]
    assert reach("storage", 9000)
    for host, port in [("postgres", 5432), (address("postgres", "metadata"), 5432), ("server", 8080),
                       (address("server", "data"), 8080), (address("server", "public"), 8080),
                       ("1.1.1.1", 443), ("169.254.169.254", 80)]:
        assert not reach(host, port), f"a worker reached {host}:{port}"

    step("running out of memory hurts only the query that did it")
    neighbour = query(b, "SELECT count(*)::INTEGER FROM range(1500000000) t WHERE range % 7 = 1", wait=0)["id"]
    for sql in ["SELECT length(repeat('x', 2000000000))", "SELECT max(length(repeat(range::VARCHAR, 900000000))) FROM range(3)"]:
        q = query(a, sql)
        assert q["state"] == "FAILED" and q["error"]["code"] == "QUERY_OUT_OF_MEMORY", q
    q = query(a, "SELECT count(*)::INTEGER FROM (SELECT range r, md5(range::VARCHAR) h FROM range(12000000) ORDER BY h)")
    assert q["state"] == "SUCCEEDED" or q["error"]["code"] == "QUERY_OUT_OF_MEMORY", q
    q = final(b, neighbour)
    assert q["state"] == "SUCCEEDED", q
    assert query(a, count)["page"]["rows"][0][0] == 50000

    step("the server is killed and comes back")
    running = query(b, "SELECT count(*) FROM range(100000000) a, range(100000) b WHERE a.range * b.range = 7", wait=0)["id"]
    docker("kill", dc("ps", "-q", "server").strip())
    dc("up", "-d", "--no-build", "--wait")
    q = final(b, running)
    assert q["error"]["code"] == "SERVER_RESTARTED" or q["state"] == "TIMED_OUT", q
    assert query(a, count)["page"]["rows"][0][0] == 50000

    step("backup and restore")
    with tempfile.TemporaryFile() as dump:
        subprocess.run([ROOT / "deploy/backup.sh"], stdout=dump, check=True)
        assert api(a, "DELETE", "/v1/datasets/t")[0] == 204
        assert query(a, count)["state"] == "FAILED"
        dc("rm", "-sf", "postgres", stderr=subprocess.DEVNULL)
        docker("volume", "rm", "aqs-deploytest_postgres")
        dump.seek(0)
        subprocess.run([ROOT / "deploy/restore.sh"], stdin=dump, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert query(a, count)["page"]["rows"][0][0] == 50000


try:
    run()
    print("deployment test passed")
except BaseException:
    print(dc("logs", "--tail", "15", "server", "worker", check=False), file=sys.stderr)
    raise
finally:
    if "--keep" not in sys.argv:
        dc("down", "-v", "--remove-orphans", check=False, stderr=subprocess.DEVNULL)
