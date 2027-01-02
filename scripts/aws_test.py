#!/usr/bin/env python3
"""Tests AQS on AWS S3: needs Docker, curl 7.86 or later, and .env.aws.

    cp deploy/aws-test.env.example .env.aws     # then fill it in
    docker build -t aqs:local .
    python3 scripts/aws_test.py

Runs compose.yaml with compose.aws.yaml in its own Compose project (aqs-awstest) and removes
it afterwards. Refuses a bucket that is not empty, and leaves it empty. `--local` replaces AWS
with RustFS under the same host name, with TLS; CI uses it.
"""
import base64, concurrent.futures, json, os, pathlib, re, subprocess, sys, tempfile, time
import urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCAL = "--local" in sys.argv
PORT = os.environ.get("AQS_TEST_PORT", "18081")
S3_PORT = os.environ.get("AQS_TEST_S3_PORT", "18443")
URL = f"http://127.0.0.1:{PORT}"
PROJECT = "aqs-awstest"
# SELECT i AS id, i * 2 AS twice FROM range(3), written by DuckDB.
PARQUET = base64.b64decode(
    "UEFSMRUAFTwVLCwVBhUAFQYVBgAAHhgCAAAABgEADQERCRwCAAAAAAAAABUAFTwVNCwVBhUAFQYVBgAAHhgCAAAABgEADQEBDiwAAAAABAAAAA"
    "AAAAAVAhk8NQAYDWR1Y2tkYl9zY2hlbWEVBAAVBCUCGAJpZCUkABUEJQIYBXR3aWNlJSQAFgYZHBksJgAcFQQZFQAZGAJpZBUCFgYWXhZOJgg8"
    "GAgCAAAAAAAAABgIAAAAAAAAAAAWACgIAgAAAAAAAAAYCAAAAAAAAAAAEREAGRwVABUAFQIAAAAmABwVBBkVABkYBXR3aWNlFQIWBhZeFlYmVj"
    "wYCAQAAAAAAAAAGAgAAAAAAAAAABYAKAgEAAAAAAAAABgIAAAAAAAAAAAREQAZHBUAFQAVAgAAABa8ARYGJggWpAEAKChEdWNrREIgdmVyc2lv"
    "biB2Mi4wLjEgKGJ1aWxkIDhkNzgxMTRlOTApGSwcAAAcAAAAGAEAAFBBUjE="
)
tmp = tempfile.TemporaryDirectory()
work = pathlib.Path(tmp.name)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def settings():
    if LOCAL:
        return {"AQS_BUCKET": "aqs-local-test", "S3_REGION": "eu-west-1", "S3_ACCESS_KEY": "localtest", "S3_SECRET_KEY": "localtestsecret"}
    file = ROOT / ".env.aws"
    if not file.exists():
        sys.exit("copy deploy/aws-test.env.example to .env.aws and fill it in")
    lines = (l.strip() for l in file.read_text().splitlines())
    found = dict(l.split("=", 1) for l in lines if l and not l.startswith("#"))
    found = {k.strip(): v.strip().strip("'\"") for k, v in found.items()}
    missing = [k for k in ("AQS_BUCKET", "S3_REGION", "S3_ACCESS_KEY", "S3_SECRET_KEY") if not found.get(k)]
    if missing:
        sys.exit(f"missing in .env.aws: {', '.join(missing)}")
    return {k: v for k, v in found.items() if v}


S3 = settings()
HOST = f"s3.{S3['S3_REGION']}.amazonaws.com"
FILES = ["-f", "compose.yaml", "-f", "compose.aws.yaml", "-f", str(work / "test.yaml")]
ENV = {k: v for k, v in os.environ.items() if not k.startswith(("AQS_", "S3_", "AWS_", "COMPOSE_"))}


def prepare():
    env = work / "env"
    subprocess.run([ROOT / "deploy/make-env.sh", env], check=True)
    # The last value of a name counts.
    extra = {"AQS_BIND": f"127.0.0.1:{PORT}", "WORKERS": 2, "WORKER_MEMORY_MB": 1024, "WORKER_CPUS": 1, "WORKER_SPILL_MB": 1000, **S3}
    with env.open("a") as f:
        # Single quotes: Compose must not expand a "$".
        f.writelines(f"{k}='{v}'\n" for k, v in extra.items())
    # Clean-up within seconds instead of hours.
    server = {"environment": {"AQS_RETENTION__DATASET_GRACE_SECS": "5", "AQS_RETENTION__WRITE_GRACE_SECS": "5", "AQS_RETENTION__SWEEP_EVERY_SECS": "2"}}
    services = {"server": server}
    if LOCAL:
        tls = work / "tls"
        tls.mkdir()
        run = lambda *a: subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=tls)
        run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=aqs test", "-keyout", "ca.key", "-out", "ca.pem")
        run("req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={HOST}", "-keyout", "rustfs_key.pem", "-out", "s3.csr")
        (tls / "ext").write_text(f"subjectAltName=DNS:{HOST}\nextendedKeyUsage=serverAuth\n")
        run("x509", "-req", "-in", "s3.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "2", "-extfile", "ext", "-out", "rustfs_cert.pem")
        for d in (work, tls):
            d.chmod(0o755)
        for f in tls.iterdir():
            f.chmod(0o644)
        image = re.search(r"image: (rustfs/\S+)", (ROOT / "compose.yaml").read_text())[1]
        services["fake-s3"] = {
            "image": image, "tmpfs": ["/data:mode=0777"], "volumes": [f"{tls}:/tls:ro"], "ports": [f"127.0.0.1:{S3_PORT}:443"],
            "environment": {"RUSTFS_ADDRESS": ":443", "RUSTFS_TLS_PATH": "/tls", "RUSTFS_REGION": S3["S3_REGION"], "RUSTFS_CONSOLE_ENABLE": "false",
                            "RUSTFS_ACCESS_KEY": S3["S3_ACCESS_KEY"], "RUSTFS_SECRET_KEY": S3["S3_SECRET_KEY"]},
            "networks": {"outbound": {"aliases": [HOST]}, "public": {"aliases": [HOST]}},
        }
        services["s3-gateway"] = {"volumes": [f"{tls}/ca.pem:/etc/ssl/certs/ca-certificates.crt:ro"]}
        server["environment"]["SSL_CERT_FILE"] = "/tls/ca.pem"
        server["volumes"] = [f"{tls}/ca.pem:/tls/ca.pem:ro"]
    (work / "test.yaml").write_text(json.dumps({"services": services}))


def dc(*args, **kw):
    kw.setdefault("check", True)
    args = ["docker", "compose", "-p", PROJECT, "--env-file", str(work / "env"), *FILES, *args]
    return subprocess.run(args, cwd=ROOT, env=ENV, text=True, stdout=subprocess.PIPE, **kw).stdout


def s3(method, key="", query=""):
    """One signed request from this machine. The secret goes through stdin, not the command line."""
    config = f'user = "{S3["S3_ACCESS_KEY"]}:{S3["S3_SECRET_KEY"]}"\n'
    if "AWS_SESSION_TOKEN" in S3:
        config += f'header = "x-amz-security-token: {S3["AWS_SESSION_TOKEN"]}"\n'
    args = ["curl", "-sS", "--max-time", "60", "-X", method, "--aws-sigv4", f"aws:amz:{S3['S3_REGION']}:s3", "-w", "\n%{http_code}", "-K", "-"]
    if LOCAL:
        args += ["--cacert", str(work / "tls/ca.pem"), "--noproxy", "*", "--connect-to", f"{HOST}:443:127.0.0.1:{S3_PORT}"]
    url = f"https://{HOST}/{S3['AQS_BUCKET']}{'/' + key if key else ''}{'?' + query if query else ''}"
    r = subprocess.run([*args, url], input=config, text=True, capture_output=True)
    assert r.returncode == 0, f"{method} on the bucket: {r.stderr.strip()}"
    body, status = r.stdout.rsplit("\n", 1)
    return int(status), body


def keys():
    """Up to 1,000 keys in the bucket."""
    status, body = s3("GET", query="list-type=2")
    if status != 200:
        sys.exit(f"cannot list the bucket: HTTP {status}\n{body[:600]}")
    return [e.text for e in ET.fromstring(body).iter() if e.tag.endswith("}Key") or e.tag == "Key"]


def api(key, method, path, body=None, raw=None):
    data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
    for attempt in range(20):
        req = urllib.request.Request(URL + path, data, {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, method=method)
        try:
            with opener.open(req, timeout=300) as r:
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            reply = e.code, json.loads(e.read() or b"null")
        if reply[0] != 429:
            break
        time.sleep(1)
    return reply


def ok(reply, *statuses):
    assert reply[0] in statuses, reply
    return reply[1]


def query(key, sql):
    q = ok(api(key, "POST", "/v1/queries", {"sql": sql, "wait_ms": 60000}), 200, 202)
    end = time.time() + 300
    while q["state"] in ("QUEUED", "RUNNING", "FINALIZING") and time.time() < end:
        time.sleep(0.5)
        q = ok(api(key, "GET", f"/v1/queries/{q['id']}"), 200)
    assert q["state"] == "SUCCEEDED", q
    return q


def rows(key, sql):
    return query(key, sql)["page"]["rows"]


started = time.time()
def step(name):
    print(f"-- {time.time() - started:5.0f} s  {name}", flush=True)


def commit(key, dataset, mode="replace"):
    v = ok(api(key, "POST", f"/v1/datasets/{dataset}/versions", {"mode": mode, "wait_ms": 60000}), 200, 201, 202)
    end = time.time() + 600
    while v["state"] not in ("READY", "FAILED") and time.time() < end:
        time.sleep(1)
        v = next(x for x in ok(api(key, "GET", f"/v1/datasets/{dataset}/versions"), 200)["versions"] if x["version"] == v["version"])
    assert v["state"] == "READY", v


def run():
    step("start")
    dc("up", "-d", "--no-build", "--wait", "--quiet-pull")
    org = dc("exec", "-T", "server", "/usr/local/bin/aqs", "bootstrap", "--organization", "test", stderr=subprocess.DEVNULL).strip()
    a, b = (ok(api(org, "POST", "/v1/projects", {"name": n}), 201)["admin_key"] for n in "ab")

    step("upload and commit Parquet")
    ok(api(a, "POST", "/v1/datasets", {"name": "small"}), 201)
    ok(api(a, "PUT", "/v1/datasets/small/files/a.parquet", raw=PARQUET), 201)
    commit(a, "small")
    assert rows(a, "SELECT id::INTEGER, twice::INTEGER FROM small ORDER BY id") == [[0, 0], [1, 2], [2, 4]]
    ok(api(a, "PUT", "/v1/datasets/small/files/b.parquet", raw=PARQUET), 201)
    commit(a, "small", "append")
    assert rows(a, "SELECT count(*)::INTEGER FROM small") == [[6]]

    step("upload a CSV file in several parts and convert it")
    n = 600_000
    text = "id,name\n" + "".join(f"{i},customer number {i:012}\n" for i in range(n))
    assert len(text) > 17 << 20
    ok(api(a, "POST", "/v1/datasets", {"name": "big"}), 201)
    ok(api(a, "PUT", "/v1/datasets/big/files/big.csv", raw=text.encode()), 201)
    commit(a, "big")
    assert rows(a, "SELECT count(*)::INTEGER, sum(id)::VARCHAR FROM big") == [[n, str(n * (n - 1) // 2)]]
    assert rows(a, "SELECT b.name FROM big b JOIN small s ON b.id = s.twice WHERE s.id = 2 LIMIT 1") == [[f"customer number {4:012}"]]

    step("read a large result page by page")
    q = query(a, "SELECT id, name FROM big ORDER BY id")
    assert [k for k in keys() if f"/q/{q['id']}/" in k], "the result is not in the bucket"
    seen, cursor = 0, None
    while True:
        page = ok(api(a, "GET", f"/v1/queries/{q['id']}/results?" + urllib.parse.urlencode({"limit": 10000, **({"cursor": cursor} if cursor else {})})), 200)
        for r in page["rows"]:
            assert int(r[0]) == seen, (r, seen)
            seen += 1
        cursor = page.get("next_cursor")
        if not cursor:
            break
    assert seen == n, seen

    step("20 queries at once")
    with concurrent.futures.ThreadPoolExecutor(20) as pool:
        for i, r in enumerate(pool.map(lambda i: rows(a, f"SELECT count(*)::INTEGER FROM big WHERE id % 20 = {i}"), range(20))):
            assert r == [[n // 20]], (i, r)
    q = ok(api(b, "POST", "/v1/queries", {"sql": "SELECT * FROM big", "wait_ms": 30000}), 200, 202)
    assert q["state"] == "FAILED", "a project read another project's dataset"

    step("workers can read this bucket and do nothing else")
    worker = dc("ps", "-q", "worker").split()[0]
    def probe(*cmd):
        return subprocess.run(["docker", "run", "--rm", "--network", f"container:{worker}", "alpine", *cmd], text=True, capture_output=True)
    def gateway(line, *headers):
        text = "\\r\\n".join([line, *headers, "Connection: close", "", ""])
        out = probe("sh", "-c", f"(printf '{text}'; sleep 3) | nc -w 10 s3-gateway 3128 | head -1").stdout.split()
        return int(out[1]) if len(out) > 1 else None
    bucket, host = S3["AQS_BUCKET"], f"Host: {HOST}"
    # The control: S3 itself answers, and wants a signature.
    assert gateway(f"GET http://{HOST}/{bucket}/x HTTP/1.1", host) in (400, 403, 404)
    control = dc("logs", "--no-log-prefix", "s3-gateway")
    assert re.search(rf"GET /{re.escape(bucket)}/x status=\d+ upstream=\d+", control), control[-2000:]
    attempts = [
        (f"PUT http://{HOST}/{bucket}/x HTTP/1.1", host, "Content-Length: 0"),
        (f"DELETE http://{HOST}/{bucket}/x HTTP/1.1", host),
        (f"GET http://{HOST}/{bucket}?list-type=2 HTTP/1.1", host),
        (f"GET http://{HOST}/{bucket}/?list-type=2 HTTP/1.1", host),
        (f"GET http://{HOST}/{bucket}/#?list-type=2 HTTP/1.1", host),
        (f"GET http://{HOST}/other-bucket/x HTTP/1.1", host),
        (f"GET http://{HOST}/{bucket}-2/x HTTP/1.1", host),
        (f"GET http://{HOST}/{bucket}/../other-bucket/x HTTP/1.1", host),
        (f"GET http://{HOST}/{bucket}/%%2e%%2e/other-bucket/x HTTP/1.1", host),
        (f"GET http://{HOST}/other-bucket/../{bucket}/x HTTP/1.1", host),
        (f"GET http://other-bucket.{HOST}/{bucket}/x HTTP/1.1", f"Host: other-bucket.{HOST}"),
        ("GET http://169.254.169.254/latest/meta-data/ HTTP/1.1", "Host: 169.254.169.254"),
        (f"CONNECT {HOST}:443 HTTP/1.1", f"Host: {HOST}:443"),
    ]
    # In parallel, because each takes seconds to close its connection.
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for (line, *_), status in zip(attempts, pool.map(lambda x: gateway(*x), attempts)):
            assert status in (400, 403, 405), f"the gateway answered {status} to: {line}"
    log = dc("logs", "--no-log-prefix", "s3-gateway")
    refused = [l for l in log.splitlines() if "status=403 upstream=-" in l]
    if "--verbose" in sys.argv:
        print(*refused, sep="\n")
    assert len(refused) >= 10, "refusals must not come from the store"
    for h, p in [(HOST, 443), ("1.1.1.1", 443), ("server", 8080), ("postgres", 5432), ("169.254.169.254", 80)]:
        assert probe("nc", "-z", "-w", "3", h, str(p)).returncode, f"a worker reached {h}:{p}"
    assert "X-Amz" not in dc("logs"), "a signed address is in the logs"

    step("everything is deleted from the bucket")
    for key in (a, b):
        for q in ok(api(key, "GET", "/v1/queries?limit=100"), 200)["queries"]:
            ok(api(key, "DELETE", f"/v1/queries/{q['id']}"), 204)
    for d in ("small", "big"):
        ok(api(a, "DELETE", f"/v1/datasets/{d}"), 204)
    end = time.time() + 120
    while left := keys():
        assert time.time() < end, f"still in the bucket: {left[:20]}"
        time.sleep(2)
    status, body = s3("GET", query="uploads=")
    assert status != 200 or "<UploadId>" not in body, "an unfinished multipart upload is left"
    if status != 200:
        print(f"   not checked: unfinished uploads (listing them answered HTTP {status})")


prepare()
mine = False
try:
    if LOCAL:
        dc("up", "-d", "--wait", "--quiet-pull", "fake-s3")
        for i in range(30):
            try:
                status, body = s3("PUT")
                assert status == 200, body
                break
            except AssertionError:
                if i == 29:
                    raise
                time.sleep(1)
    if found := keys():
        sys.exit(f"the bucket is not empty ({found[0]}, ...); use one that is for this test only")
    mine = True
    run()
    print("AWS test passed" + (" against the local stand-in, not AWS" if LOCAL else ""))
except BaseException as e:
    if not isinstance(e, SystemExit):
        print(dc("logs", "--tail", "20", "server", "worker", "s3-gateway", check=False), file=sys.stderr)
    raise
finally:
    # Stops everything that writes before the bucket is emptied.
    dc("stop", "server", "worker", check=False, stderr=subprocess.DEVNULL)
    # The bucket was empty at the start, so what is left after a failure is from this run.
    try:
        if mine:
            while left := keys():
                for k in left:
                    status, body = s3("DELETE", urllib.parse.quote(k))
                    assert status == 204, f"delete {k} yourself: HTTP {status}"
    finally:
        dc("down", "-v", "--remove-orphans", check=False, stderr=subprocess.DEVNULL)
