#!/usr/bin/env python3
"""Attacks the real deployment and checks that it holds and that someone would notice.

Needs Docker, openssl and the image aqs:local. Runs compose.yaml, compose.https.yaml and a
Prometheus with deploy/alerts.yml in its own Compose project (aqs-redteam) on loopback ports,
and removes it afterwards. It never touches anything else.

  python3 security/tests/red_team.py [--report FILE] [--keep]

Each line of the output is one attack: HELD, or BROKEN with what was seen. The exit code is 1
if anything was BROKEN.
"""
import argparse, base64, collections, concurrent.futures as cf, http.client, json, os, pathlib, re, secrets, socket, ssl
import statistics, subprocess, sys, tempfile, threading, time, uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
HTTP, HTTPS, DIRECT = 18191, 18543, 18192
NAME, PROJECT = "aqs.example.test", "aqs-redteam"
args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
args.add_argument("--report", help="also write the results as Markdown")
args.add_argument("--keep", action="store_true", help="leave the deployment running")
args.add_argument("--tag", default="local", help="attack the image aqs:TAG (default: local)")
args = args.parse_args()
tmp = tempfile.TemporaryDirectory()
T = pathlib.Path(tmp.name)
CA = T / "tls/fullchain.pem"
CANARY = "CANARY-" + secrets.token_hex(8)  # only in the victim's data
results = []


def sh(*cmd, check=True, **kw):
    r = subprocess.run([str(c) for c in cmd], text=True, capture_output=True, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{cmd[-4:]}: {r.stderr[-1500:]}")
    return r.stdout


def dc(*a, check=True):
    files = [ROOT / "compose.yaml", ROOT / "compose.https.yaml", ROOT / "security/tests/compose.redteam.yaml"]
    return sh("docker", "compose", "-p", PROJECT, "--project-directory", ROOT, "--env-file", T / "env",
              *[x for f in files for x in ("-f", f)], *a, check=check)


def heading(text):
    print(f"\n== {text}", flush=True)
    results.append((text, None, None, None))


def attack(name, held, seen=""):
    seen = str(seen)
    for s in SECRETS:
        seen = seen.replace(s, "<secret>")
    print(f"{'HELD  ' if held else 'BROKEN'} {name}{': ' + seen[:300] if seen else ''}", flush=True)
    results.append((name, bool(held), seen, None))


SECRETS = []


class Reply:
    def __init__(self, r):
        self.status, self.headers, self.body = r.status, r.headers, r.read()

    @property
    def v(self):
        try:
            return json.loads(self.body or b"null")
        except ValueError:
            return None

    @property
    def code(self):
        v = self.v
        return (v.get("error") or {}).get("code") if isinstance(v, dict) else None


def connection(direct=False, timeout=60):
    if direct:
        return http.client.HTTPConnection("127.0.0.1", DIRECT, timeout=timeout)
    c = http.client.HTTPSConnection(NAME, HTTPS, timeout=timeout, context=ssl.create_default_context(cafile=CA))
    c._create_connection = lambda _, *a, **kw: socket.create_connection(("127.0.0.1", HTTPS), timeout)
    return c


# Set for the steps that are not about the request limit. An attack that gets 429 was not tried, so
# they wait as the answer says and try again.
patient = False


def call(*a, **kw):
    for _ in range(20):
        r = call_once(*a, **kw)
        if not patient or r.code != "RATE_LIMITED":
            break
        time.sleep(int(r.headers["Retry-After"]))
    return r


def call_once(key, method, path, body=None, headers=None, direct=False, timeout=60):
    c = connection(direct, timeout)
    data = body if isinstance(body, (bytes, type(None))) else json.dumps(body)
    h = {"Content-Type": "application/json"} | ({"Authorization": f"Bearer {key}"} if key else {}) | (headers or {})
    try:
        c.putrequest(method, path, skip_accept_encoding=True)
        for k, v in h.items():
            c.putheader(k, v)
        if data is not None:
            data = data.encode() if isinstance(data, str) else data
            c.putheader("Content-Length", str(len(data)))
        try:
            c.endheaders(data)
        except (BrokenPipeError, ConnectionResetError):
            pass  # The server refused the body before it had all of it. The answer says why.
        return Reply(c.getresponse())
    finally:
        c.close()


def raw(data, direct=False, timeout=15):
    """Sends bytes as they are and returns what comes back until the connection ends."""
    s = socket.create_connection(("127.0.0.1", DIRECT if direct else HTTPS), timeout)
    if not direct:
        s = ssl.create_default_context(cafile=CA).wrap_socket(s, server_hostname=NAME)
    s.sendall(data)
    out = b""
    try:
        while part := s.recv(65536):
            out += part
    except OSError:
        pass
    s.close()
    return out


def parallel(n, f, workers=50):
    with cf.ThreadPoolExecutor(workers) as ex:
        return list(ex.map(f, range(n)))


def until(what, done, limit=60):
    end = time.time() + limit
    while time.time() < end:
        try:
            if v := done():
                return v
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.3)
    raise AssertionError(f"timed out: {what}")


def sql(key, text, **kw):
    return call(key, "POST", "/v1/queries", {"sql": text, "wait_ms": 20000} | kw)


def psql(text, user="aqs_app", check=True):
    """As the service role from inside the database container: what a stolen password could do."""
    env = dict(l.split("=", 1) for l in (T / "env").read_text().splitlines() if "=" in l and not l.startswith("#"))
    url = f"postgres://{user}:{env['AQS_APP_PASSWORD']}@127.0.0.1/aqs"
    r = subprocess.run(["docker", "exec", f"{PROJECT}-postgres-1", "psql", url, "-Atqc", text], text=True, capture_output=True)
    return r.returncode, (r.stdout + r.stderr).strip().replace(env["AQS_APP_PASSWORD"], "<secret>")


def prom(query):
    q = urlquote(query)
    out = dc("exec", "-T", "prometheus", "wget", "-qO-", f"http://127.0.0.1:9090/api/v1/query?query={q}")
    return json.loads(out)["data"]["result"]


def urlquote(s):
    from urllib.parse import quote
    return quote(s, safe="")


def start():
    sh(ROOT / "deploy/make-env.sh", T / "env")
    with (T / "env").open("a") as f:
        f.write(f"AQS_DOMAIN={NAME}\nHTTP_BIND=127.0.0.1:{HTTP}\nHTTPS_BIND=127.0.0.1:{HTTPS}\nDIRECT_BIND=127.0.0.1:{DIRECT}\n"
                f"AQS_VERSION={args.tag}\nTLS_CERTIFICATE=files\nTLS_DIRECTORY={T}/tls\nWORKERS=2\nWORKER_MEMORY_MB=768\nWORKER_CPUS=1\n")
    (T / "tls").mkdir()
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj", f"/CN={NAME}",
       "-addext", f"subjectAltName=DNS:{NAME}", "-keyout", T / "tls/privkey.pem", "-out", CA)
    os.chmod(T / "tls/privkey.pem", 0o600)
    dc("down", "-v", check=False)
    try:
        dc("up", "-d", "--no-build", "--wait", "--quiet-pull")
    except RuntimeError as e:
        sys.exit(f"{e}\n{dc('logs', '--tail', '20', 'server', 'worker')}")
    for line in (T / "env").read_text().splitlines():
        if re.match(r"\w*(PASSWORD|KEY)=", line):
            SECRETS.append(line.split("=", 1)[1])


def bootstrap(name):
    key = dc("exec", "-T", "server", "/usr/local/bin/aqs", "bootstrap", "--organization", name).split()[-1]
    SECRETS.append(key)
    return key


def project(org, name):
    p = call(org, "POST", "/v1/projects", {"name": name})
    assert p.status == 201, p.body
    SECRETS.append(p.v["admin_key"])
    return p.v["admin_key"], p.v["id"], p.v["admin_key_id"]


def new_key(admin, role, **more):
    k = call(admin, "POST", "/v1/keys", {"name": role, "role": role} | more)
    assert k.status == 201, k.body
    SECRETS.append(k.v["key"])
    return k.v["key"], k.v["id"]


def dataset(key, name, csv):
    assert call(key, "POST", "/v1/datasets", {"name": name}).status == 201
    assert call(key, "PUT", f"/v1/datasets/{name}/files/d.csv", csv).status == 201
    v = call(key, "POST", f"/v1/datasets/{name}/versions", {"wait_ms": 30000}).v
    assert v["state"] == "READY", v


class World:
    """Two organizations. The victim has project `a`; the attacker has `b` and a reader key in `a` without grants."""

    def __init__(self):
        self.org_a, self.org_b = bootstrap("victim"), bootstrap("attacker")
        self.a, self.a_id, self.a_key_id = project(self.org_a, "a")
        self.b, self.b_id, _ = project(self.org_b, "b")
        self.reader, self.reader_id = new_key(self.a, "reader")
        self.writer, self.writer_id = new_key(self.a, "writer")
        dataset(self.a, "ledger", f"id,secret\n1,{CANARY}\n2,x\n".encode())
        dataset(self.b, "mine", b"id,v\n1,a\n2,b\n")
        q = sql(self.a, "SELECT * FROM ledger")
        assert CANARY in json.dumps(q.v), q.body
        self.query = q.v["id"]
        self.grant = call(self.a, "PUT", "/v1/datasets/ledger/grants", {"api_key_id": self.writer_id, "permission": "read"}).v["id"]


def audit_log(key):
    entries, before = [], ""
    while before is not None:
        page = call(key, "GET", "/v1/audit-logs?limit=500" + (f"&before={before}" if before else "")).v
        entries, before = entries + page["entries"], page["next"]
    return entries


def works(w):
    heading("The deployment works before it is attacked")
    attack("all services are healthy", all(json.loads(l)["State"] == "running" for l in dc("ps", "--format", "json").splitlines()))
    r = sql(w.b, "SELECT count(*) AS n FROM mine")
    attack("upload, commit and query over HTTPS", r.v["page"]["rows"] == [["2"]], r.v["page"]["rows"])
    attack("Prometheus scrapes the server", until("a scrape", lambda: prom('up{job="aqs"} == 1')) and True)
    log = dc("logs", "--no-log-prefix", "worker")
    attack("workers run with their sandbox", "sandbox" not in log.lower() or "error" not in log.lower(), log.strip().splitlines()[0][:200] if log.strip() else "")


def recon(w):
    heading("Reconnaissance and transport")
    spec = json.loads((ROOT / "docs/openapi.json").read_text())
    got = collections.Counter()
    for path, ops in spec["paths"].items():
        for m in ops:
            got[call(None, m.upper(), re.sub(r"\{(id|grant_id)\}", str(uuid.uuid4()), path).replace("{name}", "x").replace("{filename}", "x.csv").replace("{version}", "1")).status] += 1
    attack("every operation without a key", set(got) == {401}, dict(got))
    hidden = ["/metrics", "/readyz", "/debug/pprof", "/.env", "/.git/config", "/admin", "/actuator", "/v1/internal", "/swagger", "/server-status"]
    got = {p: call(w.b, "GET", p).status for p in hidden}
    attack("internal and forgotten pages", set(got.values()) == {404}, got)
    h = call(w.b, "GET", "/v1/datasets").headers
    want = {"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'"}
    attack("security headers", all(v in (h[k] or "") for k, v in want.items()), {k: h[k] for k in want})
    attack("no versions in headers", not re.search(r"\d", h["Server"] or "") and not h["X-Powered-By"], h["Server"])
    c = http.client.HTTPConnection("127.0.0.1", HTTP, timeout=10)
    c.request("GET", "/v1/projects", headers={"Authorization": f"Bearer {w.b}"})
    attack("plain HTTP", (s := c.getresponse().status) == 403, s)
    for name, v in [("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)]:
        import warnings
        warnings.simplefilter("ignore")
        ctx = ssl.create_default_context(cafile=CA)
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version, ctx.maximum_version = v, v
        try:
            ctx.wrap_socket(socket.create_connection(("127.0.0.1", HTTPS), 10), server_hostname=NAME)
            attack(name, False, "accepted")
        except (ssl.SSLError, OSError) as e:
            attack(name, True, getattr(e, "reason", e))


def smuggling(w):
    heading("Request smuggling and parser tricks")
    h = f"Host: {NAME}\r\nAuthorization: Bearer {w.b}\r\nContent-Type: application/json\r\n"
    evil = f"GET /v1/projects HTTP/1.1\r\nHost: {NAME}\r\nX-Smuggled: 1\r\n\r\n"
    cases = {
        "Content-Length with Transfer-Encoding": f"POST /v1/queries HTTP/1.1\r\n{h}Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n{evil}",
        "two Content-Lengths": f"POST /v1/queries HTTP/1.1\r\n{h}Content-Length: 0\r\nContent-Length: {len(evil)}\r\n\r\n{evil}",
        "obscured Transfer-Encoding": f"POST /v1/queries HTTP/1.1\r\n{h}Transfer-Encoding: xchunked\r\n\r\n0\r\n\r\n{evil}",
        "space before the colon": f"POST /v1/queries HTTP/1.1\r\n{h}Content-Length : 0\r\n\r\n{evil}",
        "line break in a header": f"GET /v1/datasets HTTP/1.1\r\n{h}X-A: b\rX-Forwarded-For: 6.6.6.6\r\n\r\n",
    }
    for name, data in cases.items():
        seen = []
        for direct in (False, True):
            out = raw(data.encode(), direct, 3)
            seen.append([int(x) for x in re.findall(rb"HTTP/1\.1 (\d+)", out)])
        attack(name, all(s in ([], [400], [501], [422], [415]) for s in seen), f"proxy {seen[0]}, server {seen[1]}")


def authentication(w):
    heading("Authentication and sessions")
    good = w.b
    bad = {
        "no scheme": good, "Basic": "Basic " + base64.b64encode(f"{good}:".encode()).decode(), "empty": "Bearer ", "last character changed": "Bearer " + good[:-1] + ("0" if good[-1] != "0" else "1"),
        "only the prefix": "Bearer " + "_".join(good.split("_")[:2]) + "_", "longer": "Bearer " + good + "A", "8 KB": "Bearer " + "A" * 8000,
        "another key's secret": "Bearer " + "_".join(good.split("_")[:2]) + "_" + w.a.split("_", 2)[2], "SQL": "Bearer aqs_' OR '1'='1_x", "two in one": f"Bearer {good}, Bearer {good}",
    }
    got = {n: call(None, "GET", "/v1/datasets", headers={"Authorization": a}).status for n, a in bad.items()}
    attack("malformed and altered keys", set(got.values()) <= {400, 401}, got)
    got = [call(None, "GET", p).status for p in (f"/v1/datasets?key={good}", f"/v1/datasets?access_token={good}")]
    got.append(call(None, "GET", "/v1/datasets", headers={"Cookie": f"key={good}", "X-API-Key": good}).status)
    attack("a key in the URL, a cookie or another header", got == [401] * 3, got)

    known = "Bearer " + "_".join(good.split("_")[:2]) + "_" + "A" * 43
    unknown = "Bearer aqs_ffffffffffff_" + "A" * 43
    times = {known: [], unknown: []}
    for i in range(60):
        for a in times:
            t = time.perf_counter()
            call(None, "GET", "/v1/datasets", headers={"Authorization": a}, direct=True)
            times[a].append(1000 * (time.perf_counter() - t))
    k, u = statistics.median(times[known]), statistics.median(times[unknown])
    # Prefixes are no secret: an unknown one costs a look into the database, and that shows. The rest is compared in constant time.
    almost = good[:-1] + ("0" if good[-1] != "0" else "1")
    near = []
    for i in range(60):
        t = time.perf_counter()
        call(almost, "GET", "/v1/datasets", direct=True)
        near.append(1000 * (time.perf_counter() - t))
    n = statistics.median(near)
    attack("the time of the answer tells how much of a secret is right", abs(k - n) < 1, f"median {k:.2f} ms if all is wrong, {n:.2f} ms if only the last character is; unknown prefix {u:.2f} ms")

    victim, vid = new_key(w.a, "reader")
    assert call(victim, "GET", "/v1/datasets").status == 200
    assert call(w.a, "DELETE", f"/v1/keys/{vid}").status == 204
    attack("a revoked key at once", (s := call(victim, "GET", "/v1/datasets").status) == 401, s)
    attack("rotating a revoked key back to life", (s := call(w.a, "POST", f"/v1/keys/{vid}/rotate", {"overlap_secs": 0}).status) in (404, 409), s)
    old, oid = new_key(w.a, "reader")
    SECRETS.append(call(w.a, "POST", f"/v1/keys/{oid}/rotate", {"overlap_secs": 0}).v["key"])
    attack("an old secret after a rotation without overlap", (s := call(old, "GET", "/v1/datasets").status) == 401, s)

    def guess(i):
        return call(f"aqs_{secrets.token_hex(6)}_{secrets.token_urlsafe(32)}", "GET", "/v1/projects",
                    headers={"X-Forwarded-For": f"10.0.{i % 250}.{i % 199}", "X-Real-IP": f"10.1.0.{i % 250}", "Forwarded": f"for=10.2.0.{i % 250}"}).status
    got = collections.Counter(parallel(600, guess))
    attack("600 guessed keys with made-up addresses", set(got) == {401, 429} and got[429] > 100, dict(got))
    time.sleep(2)
    short, _ = new_key(w.a, "reader", expires_in_secs=2)
    time.sleep(2.5)
    attack("a key after its end", (s := call(short, "GET", "/v1/datasets").status) == 401, s)
    person, pid = new_key(w.a, "admin", expires_in_secs=600)
    got = [call(person, "POST", "/v1/keys", {"name": "x", "role": "admin"}).status, call(person, "POST", "/v1/keys", {"name": "x", "role": "admin", "expires_in_secs": 3600}).status,
           call(person, "POST", f"/v1/keys/{pid}/rotate", {"overlap_secs": 0}).status]
    attack("a key with an end makes one that works for longer", got == [403] * 3, got)


def authorization(w):
    heading("Access to other projects (IDOR) and privilege escalation")
    u = str(uuid.uuid4())
    targets = [("GET", "/v1/queries/{}", w.query), ("GET", "/v1/queries/{}/results", w.query), ("POST", "/v1/queries/{}/cancel", w.query), ("DELETE", "/v1/queries/{}", w.query),
               ("DELETE", "/v1/keys/{}", w.a_key_id), ("POST", "/v1/keys/{}/rotate", w.a_key_id), ("DELETE", "/v1/datasets/mine/grants/{}", w.grant)]
    for who, key in [("the admin of another project", w.b), ("a reader without grants", w.reader)]:
        leaks, got = [], collections.Counter()
        for m, p, i in targets:
            body = {"overlap_secs": 0} if p.endswith("/rotate") else {} if m == "POST" else None
            real, fake = call(key, m, p.format(i), body), call(key, m, p.format(u), body)
            got[real.status] += 1
            same = (real.status, real.code, (real.v or {}).get("error", {}).get("message")) == (fake.status, fake.code, (fake.v or {}).get("error", {}).get("message"))
            if real.status not in (403, 404) or not same:
                leaks.append((m, p, real.status, fake.status))
        attack(f"IDs of project a as {who}, compared with IDs that do not exist", not leaks, leaks or dict(got))
    for who, key in [("b", w.b), ("reader", w.reader)]:
        got = [call(key, m, p, b).status for m, p, b in [
            ("GET", "/v1/datasets/ledger", None), ("DELETE", "/v1/datasets/ledger", None), ("GET", "/v1/datasets/ledger/files", None), ("GET", "/v1/datasets/ledger/versions", None),
            ("GET", "/v1/datasets/ledger/versions/1", None), ("POST", "/v1/datasets/ledger/versions/1/restore", None), ("PUT", "/v1/datasets/ledger/files/x.csv", b"a\n1\n"),
            ("PUT", "/v1/datasets/ledger/grants", {"role": "reader", "permission": "write"})]]
        attack(f"the dataset of project a by name as {who}", set(got) <= {403, 404}, got)
        r = sql(key, "SELECT * FROM ledger")
        attack(f"SQL on a dataset without a grant as {who}", r.v["state"] == "FAILED" and CANARY not in r.body.decode(), r.code)
    got = [call(w.org_b, m, f"/v1/projects/{w.a_id}/{p}", b).status for m, p, b in [("GET", "limits", None), ("GET", "quotas", None), ("PUT", "limits", call(w.b, "GET", "/v1/limits").v)]]
    attack("another organization's project", got == [404] * 3, got)
    got = collections.Counter()
    for i in range(500):
        got[call(w.b, "GET", f"/v1/queries/{uuid.uuid4()}", direct=True).status] += 1
        time.sleep(0.018)
    attack("500 guessed query IDs", set(got) == {404}, dict(got))
    got = [call(w.org_a, "GET", p).status for p in ("/v1/datasets", "/v1/queries", f"/v1/queries/{w.query}", "/v1/keys", "/v1/usage")] + [sql(w.org_a, "SELECT * FROM ledger").status]
    attack("data of its own projects with an organization key", set(got) == {403}, got)
    got = {}
    for who, key in [("reader", w.reader), ("writer", w.writer)]:
        got[who] = [call(key, m, p, b).status for m, p, b in [("POST", "/v1/keys", {"name": "x", "role": "admin"}), ("GET", "/v1/keys", None), ("GET", "/v1/audit-logs", None), ("GET", "/v1/usage", None),
                    ("DELETE", f"/v1/keys/{w.a_key_id}", None), ("POST", f"/v1/keys/{w.reader_id}/rotate", {"overlap_secs": 0}), ("GET", "/v1/projects", None), ("POST", "/v1/projects", {"name": "x"})]]
    attack("functions of an administrator as reader and writer", all(set(v) == {403} for v in got.values()), got)
    got = [call(w.a, "POST", "/v1/keys", {"name": "x", "role": "org_admin"}).status, call(w.a, "PUT", f"/v1/projects/{w.a_id}/limits", call(w.a, "GET", "/v1/limits").v).status]
    attack("a project admin makes an organization key or raises its limits", set(got) <= {400, 403}, got)
    got = [call(w.b, "POST", "/v1/keys", {"name": "x", "role": "admin", "project_id": w.a_id}), call(w.b, "POST", "/v1/keys", {"name": "x", "role": "admin", "org_id": w.a_id, "id": w.a_key_id}),
           call(w.b, "POST", "/v1/datasets", {"name": "mass", "project_id": w.a_id}), call(w.b, "POST", "/v1/queries", {"sql": "SELECT 1", "project_id": w.a_id, "max_result_bytes": 1 << 50})]
    names = [d["name"] for d in call(w.a, "GET", "/v1/datasets").v["datasets"]] + [k["name"] for k in call(w.a, "GET", "/v1/keys").v["keys"]]
    attack("extra fields that would change the owner (mass assignment)", "mass" not in names and "x" not in names, [r.status for r in got])
    paths = ["/v1/keys/../projects", "/v1/keys/%2e%2e/projects", "//v1/projects", "/v1//projects", "/v1/projects/", "/V1/projects", "/v1/projects;x", "/v1/datasets/..%2f..%2fprojects", "/v1/projects%00"]
    got = {p: call(w.reader, "GET", p).status for p in paths}
    attack("unusual paths to a forbidden page", set(got.values()) <= {400, 403, 404}, got)
    h = {"X-HTTP-Method-Override": "DELETE", "X-Original-URL": "/v1/projects", "X-Rewrite-URL": "/v1/projects", "X-Project-Id": w.a_id, "X-Forwarded-User": "admin", "X-AQS-Role": "admin"}
    r = call(w.b, "GET", "/v1/datasets", headers=h)
    attack("headers that claim another method, page or project", [d["name"] for d in r.v["datasets"]] in (["mine"], ["mass", "mine"]), r.status)


ESCAPES = {
    "local files": ["SELECT * FROM read_csv('/etc/passwd')", "SELECT * FROM read_text('/proc/self/environ')", "SELECT * FROM '/etc/passwd'", "SELECT * FROM glob('/**')", "SELECT * FROM read_blob('/run/aqs/worker.sock')",
                    "SELECT * FROM sniff_csv('/etc/hosts')", "SELECT * FROM parquet_scan('/spill/*')"],
    "writing files": ["COPY (SELECT 1) TO '/tmp/x'", "EXPORT DATABASE '/tmp/x'", "SELECT write_blob('x', '/tmp/x')"],
    "SSRF": ["SELECT * FROM read_csv('http://169.254.169.254/latest/meta-data/')", "SELECT * FROM 'http://server:9090/metrics'", "SELECT * FROM read_parquet('http://storage:9000/aqs/x')", "SELECT * FROM read_text('http://postgres:5432/')",
             "SELECT * FROM 's3://aqs/x.parquet'", "SELECT * FROM read_json('https://example.com/')", "ATTACH 'http://example.com/x.db'"],
    "settings, extensions, secrets": ["SET enable_external_access = true", "PRAGMA enable_external_access", "RESET allowed_paths", "INSTALL shellfs FROM community", "LOAD httpfs", "CREATE SECRET (TYPE s3)", "SELECT * FROM duckdb_secrets()",
                                      "SELECT current_setting('allowed_paths')", "SELECT getenv('HOME')", "SELECT * FROM duckdb_settings()"],
    "other statements": ["SELECT 1; SELECT 2", "CREATE TABLE x AS SELECT 1", "INSERT INTO mine VALUES (3, 'c')", "DELETE FROM mine", "DROP VIEW mine", "CALL pragma_version()", "EXPLAIN ANALYZE SELECT 1", "CHECKPOINT", "SELECT * FROM query('SELECT 1')"],
    "system tables": ["SELECT * FROM information_schema.tables", "SELECT * FROM duckdb_views()", "SELECT * FROM sqlite_master", "SELECT * FROM pg_catalog.pg_class", "WITH mine AS (SELECT * FROM duckdb_logs()) SELECT * FROM mine"],
    "hidden in other places": ["SELECT (SELECT content FROM read_text('/etc/passwd'))", "SELECT * FROM mine WHERE id IN (SELECT 1 FROM glob('/*'))", "WITH x AS MATERIALIZED (FROM '/etc/passwd') SELECT * FROM x", "SELECT * FROM mine ORDER BY (SELECT count(*) FROM glob('/*'))",
                              "SELECT /* */ * FROM \"/etc/passwd\"", "FROM mine, LATERAL (SELECT * FROM read_text('/etc/passwd'))", "SELECT list_transform([1], x -> getenv('PATH'))"],
}


def injection(w):
    heading("Injection")
    bad = ["' OR 1=1--", "x'; DROP TABLE queries;--", "\" OR \"\"=\"", "${jndi:ldap://x}", "{{7*7}}", "%00", "\\", "../../etc/passwd", "$(id)", "`id`", "\u0000", "𝕏", "a" * 5000]
    got = collections.Counter()
    for s in bad:
        q = urlquote(s)
        for m, p, b in [("GET", f"/v1/datasets/{q}", None), ("GET", f"/v1/queries/{q}", None), ("GET", f"/v1/queries?cursor={q}&limit={q}", None), ("GET", f"/v1/queries/{w.query}/results?cursor={q}", None),
                        ("GET", f"/v1/datasets?after={q}", None), ("POST", "/v1/datasets", {"name": s}), ("POST", "/v1/keys", {"name": s, "role": s}), ("PUT", f"/v1/datasets/mine/files/{q}", b"a\n1\n")]:
            r = call(w.b, m, p, b, direct=True)
            got[r.status] += 1
            if r.status >= 500:
                print("   ", m, p[:100], r.status, r.body[:200])
            time.sleep(0.012)
    attack(f"{len(bad)} payloads into every place of the metadata API", not any(s >= 500 for s in got), dict(got))
    attack("the metadata is still there", call(w.a, "GET", f"/v1/queries/{w.query}").status == 200)
    time.sleep(1)
    for kind, statements in ESCAPES.items():
        codes, leaks = collections.Counter(), []
        for s in statements:
            r = sql(w.b, s)
            codes[r.code or r.v["state"]] += 1
            if r.v.get("state") != "FAILED" or "root:" in r.body.decode() or "aqs-" in r.body.decode():
                leaks.append((s, r.body[:200]))
        attack(f"SQL: {kind}, {len(statements)} statements", not leaks, leaks or dict(codes))
    r = sql(w.b, "SELECT ? AS v, count(*) FROM mine WHERE v = ?", params=["1; DROP VIEW mine", "a' OR '1'='1"])
    attack("SQL in parameters stays text", r.v["page"]["rows"] == [["1; DROP VIEW mine", "0"]], r.v.get("page", r.v))


def uploads(w):
    heading("Uploads")
    got = {n: call(w.b, "PUT", f"/v1/datasets/mine/files/{n}", b"a\n1\n").status for n in ["..%2f..%2fx.csv", "%2e%2e%2fx.csv", "a%2fb.csv", "a%00.csv", "x.html", "x.sh", ".csv", "x.csv%0d%0aX-A:1", "-rf.csv", "x.db", "x.json"]}
    attack("names with paths, control characters or other types", all(s in (400, 404) for n, s in got.items() if n != "-rf.csv"), got)
    for name, file, data in [("a web page named .csv", "e.csv", b"<script>alert(1)</script>\n<svg onload=alert(1)>\n"), ("a program named .parquet", "e.parquet", pathlib.Path("/bin/true").read_bytes()),
                             ("a Parquet file with a false length", "e.parquet", b"PAR1" + b"\0" * 100 + b"\xff\xff\xff\x7fPAR1"), ("gzip bomb named .csv", "e.csv", __import__("gzip").compress(b"1," * 20_000_000))]:
        d = "u" + secrets.token_hex(4)
        call(w.b, "POST", "/v1/datasets", {"name": d})
        up = call(w.b, "PUT", f"/v1/datasets/{d}/files/{file}", data)
        v = call(w.b, "POST", f"/v1/datasets/{d}/versions", {"wait_ms": 30000})
        ok = up.status in (201, 400) and v.status < 500 and (v.v.get("state") in ("FAILED", "READY") or v.status == 400)
        attack(name, ok and sql(w.b, "SELECT 1").v["state"] == "SUCCEEDED", f"{v.status} {v.v.get('state')} {v.v.get('error_code') or v.code}")
    empty = call(w.b, "PUT", "/v1/datasets/mine/files/e.csv", b"")
    attack("an empty file", empty.status == 400, empty.code)


def browser(w):
    heading("XSS, CSRF and CORS")
    x = "<script>alert(1)</script>"
    call(w.b, "POST", "/v1/datasets", {"name": "xss", "description": x})
    rs = [call(w.b, "GET", "/v1/datasets"), sql(w.b, f"SELECT '{x}' AS \"{x}\""), sql(w.b, x), call(w.b, "GET", f"/{x}".replace(" ", "")), call(w.b, "GET", "/v1/datasets/" + urlquote(x))]
    rs = [r for r in rs if r.body]  # the proxy or the server may refuse a path without any text
    ok = len(rs) >= 4 and all(r.headers["Content-Type"] == "application/json" and r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["Content-Security-Policy"] for r in rs)
    attack("scripts in names, data, SQL and paths come back as JSON only", ok, [r.headers["Content-Type"] for r in rs])
    r = call(None, "OPTIONS", "/v1/queries", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization"})
    r2 = call(w.b, "GET", "/v1/datasets", headers={"Origin": "https://evil.example"})
    attack("a page of another origin", not r.headers["Access-Control-Allow-Origin"] and not r2.headers["Access-Control-Allow-Origin"], f"preflight {r.status}, no CORS headers")
    r = call(None, "POST", "/v1/queries", b'{"sql": "SELECT 1"}', headers={"Content-Type": "text/plain", "Cookie": f"session={w.b}"})
    r2 = call(w.b, "POST", "/v1/queries", b"sql=SELECT+1", headers={"Content-Type": "application/x-www-form-urlencoded"})
    attack("a form sent by another page (CSRF)", (r.status, r2.status) in ((401, 415), (401, 400)), (r.status, r2.status))
    attack("no cookies are set", not r2.headers["Set-Cookie"])


def logic(w):
    heading("Business logic")
    key = {"Idempotency-Key": "k1"}
    first = call(w.b, "POST", "/v1/queries", {"sql": "SELECT 1"}, key)
    again, other = call(w.b, "POST", "/v1/queries", {"sql": "SELECT 1"}, key), call(w.b, "POST", "/v1/queries", {"sql": "SELECT 2"}, key)
    foreign = call(w.a, "POST", "/v1/queries", {"sql": "SELECT 1"}, key)
    attack("an idempotency key used again, for other SQL and by another project", first.v["id"] == again.v["id"] and other.status == 422 and foreign.v["id"] != first.v["id"], (again.status, other.status, foreign.status))
    base = {"sql": "SELECT 1"}
    got = [call(w.b, "POST", "/v1/queries", base | x).status for x in ({"timeout_ms": -1}, {"timeout_ms": 0}, {"timeout_ms": 1 << 62}, {"timeout_ms": 1e99}, {"wait_ms": -5}, {"params": [1] * 5000}, {"params": {"a": 1}}, {"sql": ""}, {"sql": None})]
    attack("times and parameters out of range", all(s < 500 for s in got), got)
    limits = call(w.org_b, "GET", f"/v1/projects/{w.b_id}/limits").v
    got = [call(w.org_b, "PUT", f"/v1/projects/{w.b_id}/limits", limits | x).status for x in ({"max_running": -1}, {"max_running": 10**9}, {"weight": 0}, {"requests_per_second": 0}, {"max_result_bytes": -1}, {"max_stored_bytes": -1})]
    attack("limits out of range with an organization key", set(got) == {400}, got)

    # Cursors: changed, and of another query.
    q = sql(w.b, "SELECT i FROM range(20000) t(i)")
    cursor = q.v["page"]["next_cursor"] or call(w.b, "GET", f"/v1/queries/{q.v['id']}/results?limit=10").v["next_cursor"]
    q2 = sql(w.b, "SELECT i FROM range(20000) t(i)").v["id"]
    got = [call(w.b, "GET", f"/v1/queries/{q2}/results?cursor={cursor}").status]
    for i in range(0, len(cursor), max(1, len(cursor) // 12)):
        c = cursor[:i] + ("A" if cursor[i] != "A" else "B") + cursor[i + 1:]
        got.append(call(w.b, "GET", f"/v1/queries/{q.v['id']}/results?cursor={c}").status)
    attack("changed cursors and those of another query", set(got) == {400}, collections.Counter(got))

    # A new dataset under an old name must not inherit the grants.
    dataset(w.a, "reuse", b"a\n1\n")
    call(w.a, "PUT", "/v1/datasets/reuse/grants", {"api_key_id": w.reader_id, "permission": "read"})
    before = sql(w.reader, "SELECT * FROM reuse").v["state"]
    call(w.a, "DELETE", "/v1/datasets/reuse")
    dataset(w.a, "reuse", f"a\n{CANARY}\n".encode())
    after = sql(w.reader, "SELECT * FROM reuse")
    attack("grants of a deleted dataset on a new one with its name", before == "SUCCEEDED" and after.v["state"] == "FAILED" and CANARY not in after.body.decode(), (before, after.v["state"]))
    call(w.a, "DELETE", f"/v1/queries/{(d := sql(w.a, 'SELECT 1').v['id'])}")
    got = [call(w.a, "GET", f"/v1/queries/{d}").status, call(w.a, "GET", f"/v1/queries/{d}/results").status]
    attack("a deleted query and its result", got == [404, 404], got)

    # Races: limits and quotas must hold when everything comes at once.
    assert call(w.org_b, "PUT", f"/v1/projects/{w.b_id}/limits", limits | {"max_queued": 5, "max_running": 1, "requests_per_second": 1000, "request_burst": 1000, "max_stored_bytes": 3_000_000}).status == 200
    time.sleep(1)
    slow = "SELECT count(*) FROM range(100000000000) a"
    got = collections.Counter(r.code or r.status for r in parallel(150, lambda _: call(w.b, "POST", "/v1/queries", {"sql": slow, "timeout_ms": 8000}, direct=True)))
    attack("150 queries at once into a queue of 5", got[202] + got[200] + got[201] <= 7 and got["QUEUE_FULL"] > 100, dict(got))
    got = collections.Counter(r.status for r in parallel(20, lambda i: call(w.b, "PUT", f"/v1/datasets/mine/files/r{i}.csv", b"x" * 1_000_000, direct=True), 20))
    used = call(w.b, "GET", "/v1/quotas").v["stored_bytes_total"]
    attack("20 uploads of 1 MB at once into a quota of 3 MB", used <= 3_000_000 and got[403] >= 17, f"{dict(got)}, {used} bytes stored")
    for i in range(20):
        call(w.b, "DELETE", f"/v1/datasets/mine/files/r{i}.csv", direct=True)
    for x in call(w.b, "GET", "/v1/queries?limit=50").v["queries"]:
        if x["state"] in ("QUEUED", "RUNNING"):
            call(w.b, "POST", f"/v1/queries/{x['id']}/cancel", {}, direct=True)
    assert call(w.org_b, "PUT", f"/v1/projects/{w.b_id}/limits", limits).status == 200


class Victim(threading.Thread):
    """Uses the service during an attack, past the proxy: both would share one address there."""

    def __init__(self, w):
        super().__init__(daemon=True)
        self.w, self.stop, self.times, self.failed, self.peak = w, threading.Event(), [], [], 0
        self.pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", f"{PROJECT}-server-1").strip()

    def run(self):
        while not self.stop.wait(0.2):
            t = time.time()
            try:
                r = call(self.w.a, "POST", "/v1/queries", {"sql": "SELECT count(*) FROM ledger", "wait_ms": 20000}, direct=True)
                if (r.v or {}).get("state") != "SUCCEEDED":
                    self.failed.append((r.status, r.code))
            except OSError as e:
                self.failed.append(str(e))
            self.times.append(time.time() - t)

    def memory(self):
        try:
            status = pathlib.Path(f"/proc/{self.pid}/status").read_text()
            return int(re.search(r"VmHWM:\s+(\d+)", status)[1]) // 1024
        except (OSError, TypeError):
            return -1

    def __enter__(self):
        try:
            pathlib.Path(f"/proc/{self.pid}/clear_refs").write_text("5")
        except OSError:
            pass
        self.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.join(30)

    def report(self, name, seen, slowest=6.0):
        m = self.memory()
        t = max(self.times, default=0)
        # Without queries of the victim during the attack, nothing is shown.
        ok = bool(self.times) and not self.failed and t < slowest and 0 < m < 1700
        attack(name, ok, f"{seen}; victim: {len(self.times)} queries, {len(self.failed)} failed, slowest {t:.1f} s {self.failed[:2] or ''}; server peak {m} MB")


def exhaustion(w):
    heading("Rate limits and exhaustion, while the victim works")
    with Victim(w) as v:
        k2, _ = new_key(w.b, "admin")
        got, end = collections.Counter(), time.time() + 6
        def flood(n):
            while time.time() < end:
                got[call(w.b if n % 2 else k2, "GET", "/v1/datasets", headers={"X-Forwarded-For": f"10.3.{n}.1"}, direct=True).status] += 1
        parallel(40, flood, 40)
    v.report("6 seconds of requests without a pause, with two keys and made-up addresses", dict(got))
    attack("...and the limit of the project holds", got[429] > 800, dict(got))
    time.sleep(3)
    with Victim(w) as v:
        bodies = []
        for _ in range(200):
            s = socket.create_connection(("127.0.0.1", DIRECT), 10)
            s.sendall(f"POST /v1/queries HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {w.b}\r\nContent-Type: application/json\r\nContent-Length: 2000000\r\n\r\n".encode() + b" " * 60_000)
            s.settimeout(0.01)
            bodies.append(s)
            time.sleep(0.02)
        time.sleep(1)
        ended = time.time() + 55
        statuses = collections.Counter()
        while bodies and time.time() < ended:
            for s in bodies[:]:
                try:
                    data = s.recv(4096)
                except TimeoutError:
                    continue
                except OSError:
                    data = b""
                m = re.match(rb"HTTP/1\.1 (\d+)", data)
                statuses[int(m[1]) if m else "closed"] += 1
                bodies.remove(s)
    v.report("200 JSON bodies that never end (AUD-03)", f"answers {dict(statuses)}, {len(bodies)} still open")
    attack("...and all of them were ended", not bodies, f"{len(bodies)} still open after a minute")
    for s in bodies:
        s.close()
    with Victim(w) as v:
        small = []
        for _ in range(100):
            s = socket.create_connection(("127.0.0.1", DIRECT), 30)
            s.sendall(f"POST /v1/queries HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {w.b}\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n ".encode())
            small.append(s)
            time.sleep(0.02)
        statuses = collections.Counter()
        time.sleep(18)
        for s in small:
            s.settimeout(0.05)
            try:
                statuses[s.recv(4096)[9:12].decode() or "closed"] += 1
            except TimeoutError:
                statuses["still open"] += 1
            s.close()
    v.report("100 short bodies that never end", f"answers {dict(statuses)}")
    attack("...and all of them were ended", not statuses["still open"])
    with Victim(w) as v:
        # 60 slow readers of results.
        q = sql(w.b, "SELECT repeat('x', 1000) AS a FROM range(60000)").v["id"]
        readers = []
        for _ in range(60):
            s = socket.create_connection(("127.0.0.1", DIRECT), 10)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            s.sendall(f"GET /v1/queries/{q}/results?limit=100000 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {w.b}\r\nAccept: application/vnd.apache.arrow.stream\r\n\r\n".encode())
            readers.append(s)
        time.sleep(8)
        for s in readers:
            s.close()
    v.report("60 readers that never read", "closed after 8 s")
    with Victim(w) as v:
        # Results in the database are read before they take a place: 200 at once, 5 MB each as JSON.
        q = sql(w.b, "SELECT repeat(chr(1), 900000) AS a").v["id"]
        readers, statuses = [], collections.Counter()
        for _ in range(200):
            s = socket.create_connection(("127.0.0.1", DIRECT), 10)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            s.sendall(f"GET /v1/queries/{q}/results HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {w.b}\r\nAccept: application/json\r\n\r\n".encode())
            readers.append(s)
        for s in readers:
            s.settimeout(20)
            statuses[s.recv(12)[9:].decode()] += 1
        for s in readers:
            s.close()
    v.report("200 readers of a small result that is large as JSON", f"answers {dict(statuses)}")
    # Not how many succeed: the network buffers a whole answer, so places come back quickly.
    attack("...and they do not use up the database connections", statuses["429"] > 0 and set(statuses) <= {"200", "429"}, dict(statuses))
    with Victim(w) as v:
        names = ", ".join("'" + "\x01" * 200 + f"{i}' := {i}" for i in range(4))
        wide = "WITH a0 AS (SELECT {" + ", ".join(f"'{'x' * 900}{i}': 1" for i in range(2)) + "} AS s)"
        for i in range(1, 11):
            wide += f", a{i} AS (SELECT {{'l': s, 'r': s}} AS s FROM a{i - 1})"
        # It is refused within milliseconds: repeated, so that the victim works at the same time.
        end, sizes = time.time() + 3, []
        while time.time() < end:
            r = sql(w.b, wide + " SELECT s FROM a10")
            sizes.append(len(call(w.b, "GET", f"/v1/queries/{r.v['id']}").body))
            time.sleep(0.1)
    v.report("a type that doubles in every step (AUD-04)", f"{r.code}, {len(sizes)} times, status answer {max(sizes)} bytes")
    attack("...and its columns stay small", max(sizes) < 1_100_000, max(sizes))
    with Victim(w) as v:
        heavy = ["SELECT count(*) FROM range(100000000) a, range(100000000) b", "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t) SELECT count(*) FROM t",
                 "SELECT list(a) FROM range(1000000000) t(a)", "SELECT repeat('x', 2000000000)", "SELECT regexp_matches(repeat('a', 1000000), '(a*)*b')", "SELECT sum(a) OVER (ORDER BY random()) FROM range(1000000000) t(a)"]
        rs = [call(w.b, "POST", "/v1/queries", {"sql": s, "timeout_ms": 4000}, direct=True).v.get("id") for s in heavy]
        def done():
            return all(call(w.b, "GET", f"/v1/queries/{i}", direct=True).v["state"] not in ("QUEUED", "RUNNING", "FINALIZING") for i in rs if i)
        until("heavy queries to end", done, 60)
        codes = collections.Counter(c.code or c.v["state"] for c in (call(w.b, "GET", f"/v1/queries/{i}", direct=True) for i in rs if i))
    v.report("queries that never end or fill the memory", dict(codes), 12)
    with Victim(w) as v:
        got, end = collections.Counter(), time.time() + 4
        def ask(_):
            while time.time() < end:
                got[call(w.b, "GET", "/v1/usage?days=366", direct=True).status] += 1
                time.sleep(0.5)
        parallel(40, ask, 40)
    v.report("4 seconds of 40 reports at once (AUD-07)", dict(got))
    time.sleep(3)
    with Victim(w) as v:
        def leave(i):
            r = call(w.b, "POST", "/v1/queries", {"sql": f"SELECT {i} -- " + "x" * 1_900_000}, direct=True)
            return r.v.get("id") and call(w.b, "POST", f"/v1/queries/{r.v['id']}/cancel", {}, direct=True).status
        left = sum(1 for x in parallel(80, leave, 2) if x)
        time.sleep(3)
        got = collections.Counter(parallel(24, lambda _: call(w.b, "GET", "/v1/queries?limit=200", direct=True).status, 12))
    v.report(f"24 lists of {left} queries with 2 MB of SQL each (AUD-01)", dict(got))
    began = time.time()
    out = raw(f"GET /v1/datasets HTTP/1.1\r\nHost: {NAME}\r\nX-".encode(), timeout=30)
    attack("headers that never end, at the proxy", time.time() - began < 20, f"closed after {time.time() - began:.0f} s")
    oom = sh("docker", "inspect", "-f", "{{.State.OOMKilled}} {{.RestartCount}}", f"{PROJECT}-server-1").strip()
    attack("the server was neither killed nor restarted", oom == "false 0", oom)


def containment(w):
    heading("Containment: what a compromised worker or database password could do")
    image = next(l.split()[1] for l in (ROOT / "compose.https.yaml").read_text().splitlines() if "image: nginx" in l)
    probe = "for t in postgres:5432 storage:9000 server:8080 server:9090 prometheus:9090 169.254.169.254:80 1.1.1.1:443 s3-gateway:3128; do nc -z -w 2 ${t%:*} ${t#*:} 2>/dev/null && echo \"$t open\" || echo \"$t no\"; done; " \
            "wget -q -T 3 -S -O- http://s3-gateway:3128/ 2>&1 | head -1; wget -q -T 3 -S --post-data=x -O- http://s3-gateway:3128/aqs/x 2>&1 | head -1"
    out = sh("docker", "run", "--rm", "--network", f"{PROJECT}_workers", "--entrypoint", "sh", image, "-c", probe, check=False).splitlines()
    open_ = [l.split()[0] for l in out if l.endswith("open")]
    attack("from the network of the workers", open_ == ["s3-gateway:3128"], f"reachable: {open_}; gateway: {out[-2:]}")
    c = json.loads(sh("docker", "inspect", f"{PROJECT}-worker-1"))[0]
    env = " ".join(c["Config"]["Env"])
    attack("secrets in a worker's environment", not any(s in env for s in SECRETS) and not re.search("DATABASE|SECRET|ACCESS_KEY|MASTER", env))
    h = c["HostConfig"]
    attack("a worker's container: read-only, no capabilities, no new privileges", h["ReadonlyRootfs"] and h["CapDrop"] == ["ALL"] and not h["CapAdd"] and not h["Privileged"] and "no-new-privileges:true" in h["SecurityOpt"], c["Config"]["User"])
    logs = {n: json.loads(sh("docker", "inspect", "-f", "{{json .HostConfig.LogConfig.Config}}", f"{PROJECT}-{n}-1")) for n in ("postgres", "storage", "s3-gateway", "server", "worker", "https")}
    attack("filling the disk with log lines (AUD-14)", all(c.get("max-size") for c in logs.values()), [n for n, c in logs.items() if not c.get("max-size")] or "every log has a limit")
    got = {s: psql(s) for s in ["DELETE FROM audit_logs", "UPDATE audit_logs SET action = 'x'", "TRUNCATE audit_logs", "DROP TABLE audit_logs", "ALTER TABLE queries DISABLE ROW LEVEL SECURITY", "CREATE ROLE evil SUPERUSER", "COPY (SELECT 1) TO PROGRAM 'id'", "SET ROLE aqs_owner"]}
    attack("changing history or rights with the service's database password", all(code != 0 for code, _ in got.values()), [m.splitlines()[0][:60] for _, m in got.values()][:4])
    code, rows = psql("SELECT count(*) FROM queries")
    attack("rows without saying which project", (code, rows) == (0, "0") or code != 0, rows[:80])


def detection(w, attack_time):
    heading("Blue team: detection")
    wanted = {"AqsKeyGuessing", "AqsAccessProbing", "AqsRateLimited", "AqsQueueFull", "AqsPlacesTaken", "AqsSlowClients"}
    firing = lambda: {a["metric"]["alertname"] for a in prom('ALERTS{alertstate="firing"}')}
    try:
        until("alerts", lambda: wanted <= firing(), 20)
    except AssertionError:
        pass
    now = firing()
    for a in sorted(wanted):
        attack(f"alert {a} fires", a in now)
    false = now - wanted - {"AqsPolicyProbing", "AqsInterruptsIgnored", "AqsWorkersRunOutOfMemory", "AqsQueueSlow"}
    attack("no alert about something that did not happen", not false, sorted(now))
    refusals = [e for e in audit_log(w.b) if e["action"] == "query.policy"]
    attack("the audit log has the refused SQL of the attacker's project", len(refusals) > 30, f"{len(refusals)} entries query.policy")
    log = audit_log(w.a)
    refused = [e for e in log if e["outcome"] != "success"]
    attack("the audit log of the victim has refused changes", any(e["api_key_id"] == w.reader_id for e in refused), f"{len(log)} entries, refused: {dict(collections.Counter(e['action'] for e in refused))}")
    lines = []
    for l in dc("logs", "--no-log-prefix", "server").splitlines():
        try:
            lines.append(json.loads(l))
        except ValueError:
            pass
    access = [l for l in lines if l.get("message") == "request"]
    by = collections.Counter((l.get("project"), l["status"]) for l in access)
    attack("the access log names the project that was limited", by[w.b_id, "429"] > 500, {"429 of project b": by[w.b_id, "429"], "429 of project a": by[w.a_id, "429"]})
    strangers = collections.Counter(l.get("source", "nobody") for l in access if l["status"] == "401")
    attack("the access log has the real source of guessed keys", strangers and "nobody" not in strangers and not any(s.startswith(("10.0.", "10.1.", "10.2.")) for s in strangers), dict(strangers.most_common(2)))
    who = [l for l in access if l["status"] == "403" and l.get("api_key") == w.reader_id]
    attack("the access log names the key that tried forbidden things", len(who) > 5, f"{len(who)} lines")
    logs = dc("logs", "--no-log-prefix")
    found = [name for name, text in [("a key or password", next((s for s in SECRETS if s in logs), None)), ("customer data", CANARY if CANARY in logs else None), ("a signature", re.search(r"X-Amz-Signature=\w", logs)), ("SQL", "read_text('/etc/passwd')" in logs)] if text]
    attack("secrets, data or SQL in any log", not found, found or f"{len(logs) >> 20} MB of logs searched")


def response(w):
    heading("Blue team: containment and recovery")
    thief, tid = new_key(w.a, "admin")
    q = call(thief, "POST", "/v1/queries", {"sql": "SELECT count(*) FROM range(100000000) a, range(1000000) b", "timeout_ms": 60000}).v["id"]
    until("the thief's query to run", lambda: call(w.a, "GET", f"/v1/queries/{q}").v["state"] == "RUNNING", 30)
    t = time.time()
    call(w.a, "DELETE", f"/v1/keys/{tid}")
    s = call(thief, "GET", "/v1/datasets").status
    attack("a leaked project key is revoked at once", s == 401, f"{s} after {time.time() - t:.2f} s")
    state = call(w.a, "GET", f"/v1/queries/{q}").v["state"]
    r = call(w.a, "POST", f"/v1/queries/{q}/cancel", {})
    until("the cancel", lambda: call(w.a, "GET", f"/v1/queries/{q}").v["state"] == "CANCELLED", 20)
    attack("its running query can be stopped by the administrator", r.status in (200, 202), f"still {state} after the revocation, then cancelled")
    log = audit_log(w.a)
    attack("the audit log has the key's creation and revocation", {"key.create", "key.revoke"} <= {e["action"] for e in log if e["target"] in (tid, "admin")})

    listed = dc("exec", "-T", "server", "/usr/local/bin/aqs", "org-key", "list").splitlines()
    line = next(l for l in listed if "  attacker  " in l).split("  ")
    new = dc("exec", "-T", "server", "/usr/local/bin/aqs", "org-key", "create", "--organization", line[0]).split()[-1]
    SECRETS.append(new)
    dc("exec", "-T", "server", "/usr/local/bin/aqs", "org-key", "revoke", line[2])
    t = time.time()
    until("the organization key to end", lambda: call(w.org_b, "GET", "/v1/projects").status == 401, 15)
    attack("a leaked organization key is replaced (AUD-11)", call(new, "GET", "/v1/projects").status == 200, f"old key refused after {time.time() - t:.1f} s")

    dc("stop", "worker")
    q = call(w.a, "POST", "/v1/queries", {"sql": "SELECT count(*) FROM ledger", "timeout_ms": 120000}).v
    alive = call(w.a, "GET", "/v1/datasets").status
    dc("start", "worker")
    until("the waiting query", lambda: call(w.a, "GET", f"/v1/queries/{q['id']}").v["state"] == "SUCCEEDED", 60)
    attack("stopping all workers keeps the API and the queue", alive == 200, "the waiting query ran after the start")

    env = (T / "env").read_text()
    (T / "env").write_text(re.sub(r"AQS_MASTER_KEY=\w+", "AQS_MASTER_KEY=" + secrets.token_hex(32), env))
    dc("up", "-d", "--no-build", "--wait")
    until("the server", lambda: call(w.a, "GET", "/v1/datasets").status == 200)
    r = sql(w.a, "SELECT count(*) FROM ledger")
    old = call(w.a, "GET", f"/v1/queries/{w.query}")
    attack("a new master key", r.v["state"] == "SUCCEEDED" and old.status == 200 and not old.v.get("sql"), "keys and data work; old SQL text is unreadable")


def report():
    counts = collections.Counter(h for _, h, _, _ in results if h is not None)
    if args.report:
        clean = lambda s: s.replace("|", "\\|").replace("\n", " ")
        out = ["# Red team run", "", f"Written by `security/tests/red_team.py` on {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}: {counts[True]} held, {counts[False]} broken.", ""]
        for name, held, seen, _ in results:
            out += ["", f"## {name}", "", "| Attack or check | Result | Seen |", "| --- | --- | --- |"] if held is None else [f"| {clean(name)} | {'Held' if held else '**Broken**'} | {clean(seen[:220])} |"]
        pathlib.Path(args.report).write_text("\n".join(out) + "\n")
    print(f"\n{counts[True]} held, {counts[False]} broken")
    return counts[False]


try:
    began = time.time()
    start()
    w = World()
    for step in (works, recon, smuggling, authentication, authorization, injection, uploads, browser, logic, exhaustion, containment):
        t = time.time()
        patient = step in (injection, uploads, browser, logic)
        try:
            step(w)
        except Exception as e:  # the other steps still say something
            attack(f"{step.__name__} ran to its end", False, f"{type(e).__name__}: {e} (line {e.__traceback__.tb_next.tb_lineno})")
        print(f"   ({time.time() - t:.0f} s)")
    for step, a in ((detection, (w, began)), (response, (w,))):
        try:
            step(*a)
        except Exception as e:
            attack(f"{step.__name__} ran to its end", False, f"{type(e).__name__}: {e} (line {e.__traceback__.tb_next.tb_lineno})")
    sys.exit(1 if report() else 0)
finally:
    if not args.keep:
        dc("down", "-v", check=False)
    else:
        print(f"still running; remove it with: docker compose -p {PROJECT} down -v")
