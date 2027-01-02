//! Runs the real binary against real PostgreSQL and a real S3-compatible store.
//!
//! * `AQS_TEST_PG`: superuser URL without a database name
//! * `AQS_TEST_S3`: endpoint; credentials in `AQS_TEST_S3_KEY` and `AQS_TEST_S3_SECRET`,
//!   and an existing bucket in `AQS_TEST_S3_BUCKET`
//! * `AQS_HTTPFS_EXTENSION`: path of the signed httpfs extension
#![allow(dead_code)]

use arrow::{
    array::{ArrayRef, Int64Array, RecordBatch, StringArray},
    datatypes::{DataType, Field, Schema},
};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use sqlx::{Connection, Executor, PgConnection};
use std::{
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use uuid::Uuid;

pub fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}

/// A TCP forwarder that can be cut, to simulate an outage of one dependency.
pub struct Link {
    pub addr: String,
    up: Arc<AtomicBool>,
}

impl Link {
    async fn to(target: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let up = Arc::new(AtomicBool::new(true));
        let state = up.clone();
        tokio::spawn(async move {
            while let Ok((mut a, _)) = listener.accept().await {
                let (target, state) = (target.clone(), state.clone());
                tokio::spawn(async move {
                    if !state.load(Ordering::SeqCst) {
                        return;
                    }
                    let Ok(mut b) = TcpStream::connect(target).await else { return };
                    let _ = (a.set_nodelay(true), b.set_nodelay(true));
                    let cut = async {
                        while state.load(Ordering::SeqCst) {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
                        () = cut => {}
                    }
                });
            }
        });
        Self { addr, up }
    }
    pub fn cut(&self) {
        self.up.store(false, Ordering::SeqCst);
        // Open connections notice within 20 ms; wait until all of them have.
        std::thread::sleep(Duration::from_millis(100));
    }
    pub fn restore(&self) {
        self.up.store(true, Ordering::SeqCst);
    }
}

/// A forwarder that keeps every `PUT` until its sender is gone and `release` is called: the
/// store has received a write but not finished it when the server dies.
pub struct SlowWrites {
    pub addr: String,
    pub held: Arc<AtomicUsize>,
    release: Arc<AtomicBool>,
}

impl SlowWrites {
    pub async fn to(target: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (held, release) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicBool::new(false)));
        let (h, r) = (held.clone(), release.clone());
        tokio::spawn(async move {
            while let Ok((a, _)) = listener.accept().await {
                tokio::spawn(Self::forward(a, target.clone(), h.clone(), r.clone()));
            }
        });
        Self { addr, held, release }
    }

    async fn forward(a: TcpStream, target: String, held: Arc<AtomicUsize>, release: Arc<AtomicBool>) {
        let Ok(b) = TcpStream::connect(target).await else { return };
        let ((mut from, mut to), (mut answer, mut store)) = (a.into_split(), b.into_split());
        let answers = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut answer, &mut to).await;
            // The sender is gone; wait for the answer all the same.
            let _ = tokio::io::copy(&mut answer, &mut tokio::io::sink()).await;
        });
        let mut buf = vec![0; 64 << 10];
        while let Ok(n @ 1..) = from.read(&mut buf).await {
            if buf.starts_with(b"PUT ") && !release.load(Ordering::SeqCst) {
                let mut request = buf[..n].to_vec();
                held.fetch_add(1, Ordering::SeqCst);
                let _ = from.read_to_end(&mut request).await;
                while !release.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                let _ = store.write_all(&request).await;
                break;
            }
            if store.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        // Closing at once could make the store drop the request.
        let _ = tokio::time::timeout(Duration::from_secs(5), answers).await;
    }

    pub fn release(&self) {
        self.release.store(true, Ordering::SeqCst);
    }
}

pub struct Process(Child);
impl Process {
    pub fn pid(&self) -> u32 {
        self.0.id()
    }
    /// The exit code, once it has ended by itself.
    #[allow(dead_code, reason = "not every test binary uses it")]
    pub fn ended(&mut self) -> Option<i32> {
        self.0.try_wait().unwrap().and_then(|s| s.code())
    }
    /// SIGTERM, then waits for the end.
    pub fn stop(mut self) {
        Command::new("kill").arg(self.pid().to_string()).status().unwrap();
        assert!(self.0.wait().unwrap().success());
    }
    /// SIGKILL: no clean-up, like a crash.
    pub fn crash(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub struct Stack {
    pub server: Option<Process>,
    pub workers: Vec<Process>,
    pub base: String,
    pub internal: String,
    pub org: Api,
    pub db_link: Link,
    pub s3_link: Link,
    pub admin_db: String,
    envs: Vec<(String, String)>,
    dir: TempDir,
}

/// A port that stays free while its server is restarted. The kernel gives the ports from
/// 32768 on to outgoing connections, so these are lower, and none is used twice.
fn free_port() -> u16 {
    static USED: AtomicU16 = AtomicU16::new(0);
    // Test programs may run at the same time, so each starts somewhere else.
    let first = u16::try_from(std::process::id() % 200).unwrap() * 100;
    loop {
        let port = 12_000 + (first + USED.fetch_add(1, Ordering::Relaxed)) % 20_000;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

impl Stack {
    pub async fn start(workers: usize) -> Self {
        Self::with(workers, &[]).await
    }

    pub async fn with(workers: usize, settings: &[(&str, &str)]) -> Self {
        let pg = env("AQS_TEST_PG", "postgres://postgres@127.0.0.1:55432");
        let name = format!("aqs_e2e_{}", Uuid::new_v4().simple());
        let mut admin = PgConnection::connect(&format!("{pg}/postgres")).await.expect("PostgreSQL for tests");
        for role in ["aqs_owner", "aqs_app"] {
            let _ = admin.execute(sqlx::AssertSqlSafe(format!("CREATE ROLE {role} LOGIN PASSWORD 'test'"))).await;
        }
        admin.execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name} OWNER aqs_owner"))).await.unwrap();
        let pg_host = pg.rsplit('@').next().unwrap().to_owned();
        let db_link = Link::to(pg_host.clone()).await;
        let s3 = env("AQS_TEST_S3", "http://127.0.0.1:19000");
        let s3_link = Link::to(s3.trim_start_matches("http://").to_owned()).await;

        let dir = tempfile::tempdir().unwrap();
        let (port, internal) = (free_port(), free_port());
        let app_db = format!("postgres://aqs_app:test@{}/{name}", db_link.addr);
        let set = |k: &str, v: String| (k.to_owned(), v);
        let mut envs = vec![
            set("AQS_LISTEN", format!("127.0.0.1:{port}")),
            set("AQS_INTERNAL_LISTEN", format!("127.0.0.1:{internal}")),
            set("AQS_WORKER_SOCKET", dir.path().join("w.sock").to_str().unwrap().into()),
            set("AQS_DATABASE__URL", app_db.clone()),
            set("AQS_STORAGE__BUCKET", env("AQS_TEST_S3_BUCKET", "aqs")),
            set("AQS_STORAGE__ENDPOINT", format!("http://{}", s3_link.addr)),
            set("AQS_STORAGE__ACCESS_KEY_ID", env("AQS_TEST_S3_KEY", "aqsadmin")),
            set("AQS_STORAGE__SECRET_ACCESS_KEY", env("AQS_TEST_S3_SECRET", "aqsadminsecret")),
            set("AQS_STORAGE__ALLOW_HTTP", "true".into()),
            set("AQS_SECRETS__MASTER_KEY", "ab".repeat(32)),
            set("AQS_RETENTION__SWEEP_EVERY_SECS", "1".into()),
            set("AQS_RETENTION__WRITE_GRACE_SECS", "3".into()),
            set("AQS_LOG", env("AQS_LOG", "warn")),
        ];
        envs.extend(settings.iter().map(|(k, v)| set(k, (*v).into())));

        let bin = env!("CARGO_BIN_EXE_aqs");
        let owner = format!("postgres://aqs_owner:test@{pg_host}/{name}");
        let migrated = Command::new(bin)
            .args(["migrate", "--service-role", "aqs_app", "--database-url", &owner])
            .output()
            .unwrap();
        assert!(migrated.status.success(), "{}", String::from_utf8_lossy(&migrated.stderr));
        let boot = Command::new(bin)
            .args(["bootstrap", "--organization", "acme", "--database-url", &app_db])
            .stderr(Stdio::inherit())
            .output();
        // The link runs on this runtime, so the blocking call must not starve it.
        let boot = boot.unwrap();
        assert!(boot.status.success());
        let base = format!("http://127.0.0.1:{port}");
        let org = Api::new(&base, String::from_utf8(boot.stdout).unwrap().trim());
        let mut s = Self {
            server: None,
            workers: vec![],
            base,
            internal: format!("http://127.0.0.1:{internal}"),
            org,
            db_link,
            s3_link,
            admin_db: format!("{pg}/{name}"),
            envs,
            dir,
        };
        s.start_server();
        for _ in 0..workers {
            s.add_worker();
        }
        if workers > 0 {
            s.wait_ready().await;
        } else {
            while s.org.http.get(format!("{}/healthz", s.internal)).send().await.is_err() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        s
    }

    /// Where workers connect.
    pub fn socket(&self) -> std::path::PathBuf {
        self.dir.path().join("w.sock")
    }

    /// Keys of everything a project has in the object store.
    pub async fn objects(&self, project: &Api) -> Vec<String> {
        use futures_util::TryStreamExt;
        use object_store::ObjectStore;
        let prefix = self
            .sql::<String>(&format!("SELECT prefix FROM storage_connections WHERE project_id = '{}'", project.project))
            .await;
        let store = object_store::aws::AmazonS3Builder::new()
            .with_endpoint(env("AQS_TEST_S3", "http://127.0.0.1:19000"))
            .with_bucket_name(env("AQS_TEST_S3_BUCKET", "aqs"))
            .with_access_key_id(env("AQS_TEST_S3_KEY", "aqsadmin"))
            .with_secret_access_key(env("AQS_TEST_S3_SECRET", "aqsadminsecret"))
            .with_region("us-east-1")
            .with_allow_http(true)
            .build()
            .unwrap();
        let list = store.list(Some(&prefix[0].as_str().into()));
        let mut keys: Vec<String> = list.map_ok(|m| m.location.to_string()).try_collect().await.unwrap();
        keys.sort();
        keys
    }

    /// Waits until the store holds only what the metadata refers to.
    pub async fn assert_no_stray_objects(&self, project: &Api) {
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            let mut known = self
                .sql::<String>(&format!(
                    "SELECT object_key FROM dataset_files WHERE project_id = '{0}'
                     UNION SELECT object_key FROM dataset_uploads WHERE project_id = '{0}' AND version_id IS NULL",
                    project.project
                ))
                .await;
            known.sort();
            let results = self
                .sql::<String>(&format!(
                    "SELECT query_id::text FROM query_results WHERE project_id = '{}' AND manifest_key IS NOT NULL",
                    project.project
                ))
                .await;
            let mut have = self.objects(project).await;
            have.retain(|k| !results.iter().any(|q| k.contains(&format!("/q/{q}/"))));
            if have == known {
                return;
            }
            assert!(Instant::now() < until, "in the store: {have:#?}\nknown: {known:#?}");
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    /// Stops the server and starts it with other settings.
    pub async fn restart_with(&mut self, settings: &[(&str, &str)]) {
        self.server.take().unwrap().stop();
        self.envs.extend(settings.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())));
        self.start_server();
        self.wait_ready().await;
    }

    pub fn start_server(&mut self) {
        self.start_server_with_log(Stdio::inherit());
    }

    pub fn start_server_with_log(&mut self, log: Stdio) {
        let child = Command::new(env!("CARGO_BIN_EXE_aqs"))
            .arg("server")
            .env_remove("AQS_HTTPFS_EXTENSION")
            .envs(self.envs.clone())
            .stderr(log)
            .spawn()
            .unwrap();
        self.server = Some(Process(child));
    }

    /// Starts another server with superuser access to the database, and returns its output.
    pub fn start_as_superuser(&self) -> std::process::Output {
        Command::new("timeout")
            .args(["20", env!("CARGO_BIN_EXE_aqs"), "server"])
            .env_remove("AQS_HTTPFS_EXTENSION")
            .envs(self.envs.clone())
            .env("AQS_DATABASE__URL", &self.admin_db)
            .output()
            .unwrap()
    }

    /// Another server on the same database, with addresses and workers of its own.
    #[allow(dead_code, reason = "not every test binary uses it")]
    pub fn second_server(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_aqs"));
        c.arg("server").env_remove("AQS_HTTPFS_EXTENSION").envs(self.envs.clone());
        for listener in ["AQS_LISTEN", "AQS_INTERNAL_LISTEN"] {
            c.env(listener, format!("127.0.0.1:{}", free_port()));
        }
        c.env("AQS_WORKER_SOCKET", self.dir.path().join("second.sock"));
        c
    }

    pub fn add_worker(&mut self) {
        let n = self.workers.len();
        let child = Command::new(env!("CARGO_BIN_EXE_aqs"))
            .arg("worker")
            .env("AQS_LOG", env("AQS_LOG", "warn"))
            .env("AQS_WORKER__SOCKET", self.dir.path().join("w.sock"))
            .env("AQS_WORKER__SPILL_DIR", self.dir.path().join(format!("spill{n}")))
            .env("AQS_WORKER__MEMORY_MB", "512")
            .env("AQS_WORKER__THREADS", "1")
            .env("AQS_WORKER__HTTPFS_EXTENSION", std::env::var("AQS_HTTPFS_EXTENSION").expect("AQS_HTTPFS_EXTENSION"))
            .env("AQS_WORKER__REQUIRE_SANDBOX", env("AQS_TEST_REQUIRE_SANDBOX", "true"))
            .spawn()
            .unwrap();
        self.workers.push(Process(child));
    }

    pub async fn wait_ready(&self) {
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            let r = self.org.http.get(format!("{}/readyz", self.internal)).send().await;
            if r.is_ok_and(|r| r.status() == 200) {
                return;
            }
            assert!(Instant::now() < until, "the stack did not become ready");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub async fn metrics(&self) -> String {
        self.org.http.get(format!("{}/metrics", self.internal)).send().await.unwrap().text().await.unwrap()
    }

    /// A new project; returns its admin.
    pub async fn project(&self, name: &str) -> Api {
        let p = self.org.post("/v1/projects", json!({ "name": name })).await.ok(201);
        let mut api = Api::new(&self.base, p["admin_key"].as_str().unwrap());
        api.project = p["id"].as_str().unwrap().into();
        api
    }

    pub async fn set_limits(&self, project: &Api, change: Value) {
        let path = format!("/v1/projects/{}/limits", project.project);
        let mut l = self.org.get(&path).await.ok(200);
        for (k, v) in change.as_object().unwrap() {
            assert!(l.get(k).is_some(), "unknown limit {k}");
            l[k] = v.clone();
        }
        self.org.send(Method::PUT, &path, Some(l)).await.ok(200);
    }

    /// Runs a statement as the superuser.
    #[allow(dead_code, reason = "not every test binary uses it")]
    pub async fn execute(&self, statement: &str) {
        let mut c = PgConnection::connect(&self.admin_db).await.unwrap();
        c.execute(sqlx::AssertSqlSafe(statement.to_owned())).await.unwrap();
    }

    pub async fn sql<T>(&self, query: &str) -> Vec<T>
    where
        T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres> + Send + Unpin,
    {
        let mut c = PgConnection::connect(&self.admin_db).await.unwrap();
        sqlx::query_scalar(sqlx::AssertSqlSafe(query.to_owned())).fetch_all(&mut c).await.unwrap()
    }
}

#[derive(Debug)]
pub struct Reply {
    pub status: StatusCode,
    pub headers: reqwest::header::HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    #[track_caller]
    pub fn ok(self, status: u16) -> Value {
        assert_eq!(self.status.as_u16(), status, "{}", String::from_utf8_lossy(&self.body));
        self.json()
    }
    #[track_caller]
    pub fn fails(self, status: u16, code: &str) -> Value {
        let j = self.json();
        assert_eq!((self.status.as_u16(), j["error"]["code"].as_str()), (status, Some(code)), "{j}");
        j
    }
}

#[derive(Clone)]
pub struct Api {
    pub http: Client,
    pub base: String,
    pub key: String,
    pub project: String,
}

impl Api {
    pub fn new(base: &str, key: &str) -> Self {
        let http = Client::builder().no_proxy().timeout(Duration::from_secs(60)).build().unwrap();
        Self { http, base: base.into(), key: key.into(), project: String::new() }
    }
    pub fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.http.request(method, format!("{}{path}", self.base)).bearer_auth(&self.key)
    }
    pub async fn finish(r: reqwest::RequestBuilder) -> Reply {
        let r = r.send().await.unwrap();
        Reply { status: r.status(), headers: r.headers().clone(), body: r.bytes().await.unwrap().to_vec() }
    }
    pub async fn send(&self, method: Method, path: &str, body: Option<Value>) -> Reply {
        let mut r = self.request(method, path);
        if let Some(b) = body {
            r = r.json(&b);
        }
        Self::finish(r).await
    }
    pub async fn get(&self, path: &str) -> Reply {
        self.send(Method::GET, path, None).await
    }
    pub async fn post(&self, path: &str, body: Value) -> Reply {
        self.send(Method::POST, path, Some(body)).await
    }
    pub async fn delete(&self, path: &str) -> Reply {
        self.send(Method::DELETE, path, None).await
    }
    pub async fn upload(&self, dataset: &str, file: &str, data: Vec<u8>) -> Reply {
        Self::finish(self.request(Method::PUT, &format!("/v1/datasets/{dataset}/files/{file}")).body(data)).await
    }
    pub async fn commit(&self, dataset: &str, mode: &str) -> Value {
        let v = self
            .post(&format!("/v1/datasets/{dataset}/versions"), json!({ "mode": mode, "wait_ms": 30000 }))
            .await
            .ok(200);
        assert_eq!(v["state"], "READY", "{v}");
        v
    }
    /// Creates a dataset from one file.
    pub async fn dataset(&self, name: &str, file: &str, data: Vec<u8>) {
        self.post("/v1/datasets", json!({ "name": name })).await.ok(201);
        self.upload(name, file, data).await.ok(201);
        self.commit(name, "replace").await;
    }
    pub async fn new_key(&self, role: &str) -> (Api, String) {
        let k = self.post("/v1/keys", json!({ "name": role, "role": role })).await.ok(201);
        let mut api = Api::new(&self.base, k["key"].as_str().unwrap());
        api.project = self.project.clone();
        (api, k["id"].as_str().unwrap().into())
    }
    /// Runs a query and returns its final view, with the first page when it succeeded.
    pub async fn query(&self, sql: &str) -> Value {
        self.post("/v1/queries", json!({ "sql": sql, "wait_ms": 30000 })).await.ok(200)
    }
    #[track_caller]
    pub fn rows_of(v: &Value) -> Value {
        assert_eq!(v["state"], "SUCCEEDED", "{v}");
        v["page"]["rows"].clone()
    }
    pub async fn rows(&self, sql: &str) -> Value {
        Self::rows_of(&self.query(sql).await)
    }
    pub async fn error(&self, sql: &str) -> String {
        let v = self.query(sql).await;
        v["error"]["code"].as_str().unwrap_or_else(|| panic!("{sql} did not fail: {v}")).to_owned()
    }
    pub async fn submit(&self, sql: &str) -> String {
        self.post("/v1/queries", json!({ "sql": sql })).await.ok(202)["id"].as_str().unwrap().into()
    }
    pub async fn wait_for(&self, id: &str, limit: Duration, done: impl Fn(&Value) -> bool) -> Value {
        let until = Instant::now() + limit;
        loop {
            let v = self.get(&format!("/v1/queries/{id}")).await.ok(200);
            if done(&v) {
                return v;
            }
            assert!(Instant::now() < until, "still waiting after {limit:?}: {v}");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    pub async fn wait_state(&self, id: &str, state: &str) -> Value {
        self.wait_for(id, Duration::from_secs(20), |v| v["state"] == state).await
    }
    pub async fn wait_final(&self, id: &str) -> Value {
        self.wait_for(id, Duration::from_secs(40), is_final).await
    }
}

pub fn is_final(v: &Value) -> bool {
    ["SUCCEEDED", "FAILED", "CANCELLED", "TIMED_OUT"].contains(&v["state"].as_str().unwrap())
}

/// Keeps a worker busy for long, but reacts to interrupts.
pub const SLOW: &str = "SELECT count(*) FROM range(100000000) a, range(100000) b WHERE a.range * b.range = 7";

/// `id` counts from `from`; `label` is `tag` plus the ID.
pub fn parquet(tag: &str, from: i64, rows: i64) -> Vec<u8> {
    let ids: ArrayRef = Arc::new(Int64Array::from_iter_values(from..from + rows));
    let labels: ArrayRef = Arc::new(StringArray::from_iter_values((from..from + rows).map(|i| format!("{tag}{i}"))));
    let schema = Schema::new(vec![Field::new("id", DataType::Int64, true), Field::new("label", DataType::Utf8, true)]);
    let batch = RecordBatch::try_new(Arc::new(schema), vec![ids, labels]).unwrap();
    let mut out = vec![];
    let mut w = parquet::arrow::ArrowWriter::try_new(&mut out, batch.schema(), None).unwrap();
    w.write(&batch).unwrap();
    w.close().unwrap();
    out
}

/// One integer column with the given name.
#[allow(dead_code, reason = "not every test binary uses it")]
pub fn parquet_named(column: &str, rows: i64) -> Vec<u8> {
    let ids: ArrayRef = Arc::new(Int64Array::from_iter_values(0..rows));
    let batch = RecordBatch::try_from_iter([(column, ids)]).unwrap();
    let mut out = vec![];
    let mut w = parquet::arrow::ArrowWriter::try_new(&mut out, batch.schema(), None).unwrap();
    w.write(&batch).unwrap();
    w.close().unwrap();
    out
}
