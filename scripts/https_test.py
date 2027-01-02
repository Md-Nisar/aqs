#!/usr/bin/env python3
"""Tests compose.https.yaml: needs Docker, openssl and the image aqs:local.

Runs in its own Compose project (aqs-httpstest) and removes it afterwards: first with a
certificate from files, then with one that Pebble, the test server of Let's Encrypt, issues
after a real HTTP-01 check.
"""
import collections, concurrent.futures, http.client, json, os, pathlib, socket, ssl, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
HTTP, HTTPS = int(os.environ.get("AQS_TEST_HTTP_PORT", "18091")), int(os.environ.get("AQS_TEST_HTTPS_PORT", "18443"))
NAME = "aqs.example.test"
PEBBLE = "ghcr.io/letsencrypt/pebble@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef"
tmp = tempfile.TemporaryDirectory()
T = pathlib.Path(tmp.name)
subprocess.run([ROOT / "deploy/make-env.sh", T / "env"], check=True)
with (T / "env").open("a") as f:
    f.write(f"AQS_DOMAIN={NAME}\nHTTP_BIND=127.0.0.1:{HTTP}\nHTTPS_BIND=127.0.0.1:{HTTPS}\nWORKERS=1\nWORKER_MEMORY_MB=512\nWORKER_CPUS=1\n")
    f.write(f"TLS_CERTIFICATE=files\nTLS_DIRECTORY={T}/tls\n")
FILES = [ROOT / "compose.yaml", ROOT / "compose.https.yaml"]


def sh(*cmd, check=True):
    r = subprocess.run([str(c) for c in cmd], text=True, capture_output=True)
    if check and r.returncode:
        raise RuntimeError(f"{cmd[-4:]}: {r.stderr[-800:]}")
    return r.stdout


def dc(*args, check=True):
    return sh("docker", "compose", "-p", "aqs-httpstest", "--env-file", T / "env", *[x for f in FILES for x in ("-f", f)], *args, check=check)


def connect(ca, name=NAME, timeout=60):
    c = http.client.HTTPSConnection(name, HTTPS, timeout=timeout, context=ssl.create_default_context(cafile=ca))
    c._create_connection = lambda _, *a, **kw: socket.create_connection(("127.0.0.1", HTTPS), timeout)
    return c


def api(ca, key, method, path, body=None, headers={}):
    c = connect(ca)
    data = body if isinstance(body, bytes) or body is None else json.dumps(body)
    c.request(method, path, data, {"Authorization": f"Bearer {key}", "Content-Type": "application/json"} | headers)
    r = c.getresponse()
    v = r.read()
    c.close()
    return r.status, v if "arrow" in r.headers["Content-Type"] else json.loads(v or b"null"), r.headers


def until(what, done, limit=60):
    end = time.time() + limit
    while True:
        try:
            if v := done():
                return v
        except (OSError, ssl.SSLError, http.client.HTTPException) as e:
            what = f"{what.split(' (')[0]} ({e})"
        assert time.time() < end, what
        time.sleep(0.5)


def step(name):
    print(f"-- {name}", flush=True)


def with_files():
    (T / "tls").mkdir()
    ca = T / "tls/fullchain.pem"
    def issue():
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
           "-subj", f"/CN={NAME}", "-addext", f"subjectAltName=DNS:{NAME}", "-keyout", T / "tls/privkey.pem", "-out", ca)
        os.chmod(T / "tls/privkey.pem", 0o600)
    issue()
    step("start with a certificate from files")
    dc("up", "-d", "--no-build", "--wait", "--quiet-pull")
    org = dc("exec", "-T", "server", "/usr/local/bin/aqs", "bootstrap", "--organization", "test").splitlines()[-1]
    until("the API over HTTPS", lambda: api(ca, org, "GET", "/v1/projects")[0] == 200)
    status, p, headers = api(ca, org, "POST", "/v1/projects", {"name": "a"})
    assert status == 201 and headers["Strict-Transport-Security"], (status, p, headers)
    key = p["admin_key"]

    step("files, queries and results of many MB pass through")
    assert api(ca, key, "POST", "/v1/datasets", {"name": "t"})[0] == 201
    csv = b"id,name\n" + b"".join(b"%d,%064d\n" % (i, i) for i in range(400_000))
    assert api(ca, key, "PUT", "/v1/datasets/t/files/t.csv", csv)[0] == 201
    v = api(ca, key, "POST", "/v1/datasets/t/versions", {"wait_ms": 30000})[1]
    assert v["state"] == "READY" and v["row_count"] == 400_000, v
    q = api(ca, key, "POST", "/v1/queries", {"sql": "SELECT * FROM t", "wait_ms": 30000})[1]
    assert q["state"] == "SUCCEEDED", q
    size, cursor = 0, ""
    while cursor is not None:
        status, page, headers = api(ca, key, "GET", f"/v1/queries/{q['id']}/results?cursor={cursor}"[:None if cursor else -8],
                                    headers={"Accept": "application/vnd.apache.arrow.stream"})
        assert status == 200, page
        size, cursor = size + len(page), headers["AQS-Next-Cursor"]
    assert size > 400_000 * 64, size
    logs = dc("logs", "--no-log-prefix", "https")
    assert f"/v1/queries/{q['id']}/results" in logs and "cursor=" not in logs

    step("the only way in is HTTPS under the right name")
    published = {s["Service"]: [x["PublishedPort"] for x in s["Publishers"] or [] if x["PublishedPort"]] for s in map(json.loads, dc("ps", "--format", "json").splitlines())}
    assert {k for k, v in published.items() if v} == {"https"}, published
    c = http.client.HTTPConnection("127.0.0.1", HTTP, timeout=10)
    c.request("GET", "/v1/projects", headers={"Authorization": f"Bearer {org}"})
    r = c.getresponse()
    assert r.status == 403 and b"https" in r.read(), r.status
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    try:
        context.wrap_socket(socket.create_connection(("127.0.0.1", HTTPS), 10), server_hostname="other.example.test")
        raise AssertionError("another name was accepted")
    except ssl.SSLError:
        pass

    step("new certificate files are used after a reload")
    issue()  # the old one is not valid for the new file
    dc("exec", "-T", "https", "nginx", "-c", "/tmp/nginx/nginx.conf", "-s", "reload")
    # For a moment, nginx still answers some connections with the old certificate.
    def only_new():
        for _ in range(20):
            assert api(ca, org, "GET", "/v1/projects")[0] == 200
            time.sleep(0.05)
        return True
    until("only the new certificate", only_new, 15)

    step("clients cannot choose the address in the audit log")
    assert api(ca, key, "POST", "/v1/datasets", {"name": "u"}, {"X-Forwarded-For": "6.6.6.6"})[0] == 201
    log = json.dumps(api(ca, key, "GET", "/v1/audit-logs")[1])
    client = next(line.split()[1] for line in dc("logs", "--no-log-prefix", "https").splitlines() if " POST /v1/datasets " in line)
    assert client in log and "6.6.6.6" not in log, (client, log[:500])

    step("a client that is slow to send its headers is cut off")
    s = context.wrap_socket(socket.create_connection(("127.0.0.1", HTTPS), 30), server_hostname=NAME)
    s.sendall(b"GET /v1/projects HTTP/1.1\r\nHost: " + NAME.encode() + b"\r\nX-")
    began = time.time()
    s.recv(1000)
    assert 5 < time.time() - began < 20, time.time() - began

    step("one address cannot flood the server")
    def burst(n):
        found, c = collections.Counter(), connect(ca)
        for _ in range(n):
            c.request("GET", "/v1/projects?cursor=secret", headers={"Authorization": "Bearer wrong"})
            r = c.getresponse()
            body = json.loads(r.read())
            found[r.status, body["error"]["code"], r.headers["Retry-After"]] += 1
        return found
    with concurrent.futures.ThreadPoolExecutor(20) as pool:
        found = sum(pool.map(burst, [40] * 20), collections.Counter())
    assert found[429, "RATE_LIMITED", "1"] > 100 and found[401, "UNAUTHENTICATED", None] >= 200 and len(found) == 2, found
    logs = dc("logs", "--no-log-prefix", "https")
    assert " /v1/projects status=429 " in logs and "cursor=" not in logs, "a refused request is in the log with its cursor"
    time.sleep(3)
    idle = []
    for _ in range(230):  # requests whose body never comes
        s = context.wrap_socket(socket.create_connection(("127.0.0.1", HTTPS), 30), server_hostname=NAME)
        s.sendall(f"PUT /v1/datasets/t/files/x.csv HTTP/1.1\r\nHost: {NAME}\r\nAuthorization: Bearer {key}\r\nContent-Length: 9\r\n\r\n".encode())
        idle.append(s)
    idle[-1].settimeout(3)
    answer = idle[-1].recv(4000)
    assert b" 429 " in answer and b"connections from this address" in answer, answer
    [s.close() for s in idle]

    step("the server is replaced")
    dc("stop", "server")
    status, v, headers = api(ca, key, "GET", "/v1/datasets")
    assert status == 503 and v["error"]["retryable"] and headers["Retry-After"], (status, v)
    api(ca, key, "GET", "/v1/queries?cursor=secret")
    assert "cursor=" not in dc("logs", "--no-log-prefix", "https")
    dc("rm", "-f", "server")
    dc("up", "-d", "--no-build", "--wait")
    until("the new server", lambda: api(ca, key, "GET", "/v1/datasets")[0] == 200)
    i = json.loads(sh("docker", "inspect", dc("ps", "-q", "https").strip()))[0]["HostConfig"]
    assert i["ReadonlyRootfs"] and i["CapDrop"] == ["ALL"] and i["Memory"] and i["PidsLimit"], i
    return key


def automatic(key):
    step("a certificate from an ACME server")
    config = {"pebble": {"listenAddress": "0.0.0.0:14000", "managementListenAddress": "0.0.0.0:15000", "httpPort": 80, "tlsPort": 443,
              "certificate": "test/certs/localhost/cert.pem", "privateKey": "test/certs/localhost/key.pem",
              "retryAfter": {"authz": 1, "order": 1}, "profiles": {"default": {"description": "", "validityPeriod": 7776000}}}}
    (T / "pebble.json").write_text(json.dumps(config))
    created = sh("docker", "create", PEBBLE).strip()
    sh("docker", "cp", f"{created}:/test/certs/pebble.minica.pem", T / "acme-ca.pem")
    sh("docker", "rm", created)
    [os.chmod(T / f, 0o644) for f in ("pebble.json", "acme-ca.pem")]
    (T / "acme.json").write_text(json.dumps({"services": {
        "pebble": {"image": PEBBLE, "command": ["-config", "/pebble.json"], "networks": ["public"],
                   "environment": {"PEBBLE_VA_NOSLEEP": "1"}, "ports": ["127.0.0.1::15000"], "volumes": [f"{T}/pebble.json:/pebble.json:ro"]},
        "https": {"networks": {"public": {"aliases": [NAME]}}, "volumes": [f"{T}/acme-ca.pem:/acme-ca.pem:ro"]}}}))
    FILES.append(T / "acme.json")
    with (T / "env").open("a") as f:
        f.write("TLS_CERTIFICATE=automatic\nACME_DIRECTORY=https://pebble:14000/dir\nACME_CA_FILE=/acme-ca.pem\n")
    dc("up", "-d", "--no-build", "--wait", "--quiet-pull", "pebble")
    address = dc("port", "pebble", "15000").strip()
    def root():
        c = http.client.HTTPSConnection(address, timeout=5, context=ssl._create_unverified_context())
        c.request("GET", "/roots/0")
        return c.getresponse().read()
    (T / "root.pem").write_bytes(until("the root of the ACME server", root))
    dc("up", "-d", "--no-build", "--wait")
    ca = T / "root.pem"
    until("the certificate", lambda: api(ca, key, "GET", "/v1/datasets")[0] == 200, 120)

    step("it survives a restart")
    def serial():
        c = connect(ca)
        c.connect()
        return c.sock.getpeercert()["serialNumber"]
    before = serial()
    dc("stop", "pebble")
    dc("rm", "-sf", "https")
    dc("up", "-d", "--no-build", "--wait", "--no-deps", "https")
    until("HTTPS after a restart", lambda: api(ca, key, "GET", "/v1/datasets")[0] == 200)
    assert serial() == before


try:
    automatic(with_files())
    print("HTTPS test passed")
except BaseException:
    print(dc("logs", "--tail", "25", "https", "server", check=False), file=sys.stderr)
    raise
finally:
    if "--keep" not in sys.argv:
        dc("down", "-v", "--remove-orphans", check=False)
