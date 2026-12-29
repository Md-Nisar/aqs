//! The `aqs` binary: one program, one role per process.

use anyhow::Context;
use aqs_server::{ServerConfig, secrets::new_key};
use aqs_store::{Db, Objects, identity::NewSecret};
use aqs_worker::WorkerConfig;
use clap::{Parser, Subcommand};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    time::Duration,
};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "aqs", version, about = "Managed analytical query service")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the API and schedule queries.
    Server {
        /// TOML file; `AQS_` environment variables override it.
        #[arg(long, env = "AQS_CONFIG")]
        config: Option<String>,
    },
    /// Run one sandboxed worker. Settings come from `AQS_WORKER__*`.
    Worker,
    /// Development only: run several workers without containers.
    WorkerPool {
        #[arg(long, default_value_t = 4)]
        count: usize,
    },
    /// Create or upgrade the database schema, as its owner.
    Migrate {
        #[arg(long, env = "AQS_OWNER_DATABASE_URL", hide_env_values = true)]
        database_url: String,
        /// Existing role the server connects as; it receives the rights it needs.
        #[arg(long)]
        service_role: Option<String>,
    },
    /// Create an organization and print its key.
    Bootstrap {
        /// The server's own database URL.
        #[arg(long, env = "AQS_DATABASE__URL", hide_env_values = true)]
        database_url: String,
        #[arg(long)]
        organization: String,
    },
    /// Development only: create the bucket named in the `AQS_STORAGE__*` settings.
    CreateBucket,
    /// Print the OpenAPI specification.
    Openapi,
    /// Exit with 0 if the server is ready.
    Healthcheck {
        #[arg(long, env = "AQS_INTERNAL_LISTEN", default_value = "127.0.0.1:9090")]
        internal_listen: SocketAddr,
    },
    /// Started by a worker for its child process.
    #[command(hide = true)]
    WorkerEngine { config: String },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    // Must stay first: the engine confines itself while it has a single thread.
    if let Command::WorkerEngine { config } = cli.command {
        init_logs();
        return aqs_worker::engine_main::run(serde_json::from_str(&config)?);
    }
    init_logs();
    let threads = matches!(cli.command, Command::Server { .. });
    let mut runtime = if threads {
        tokio::runtime::Builder::new_multi_thread()
    } else {
        tokio::runtime::Builder::new_current_thread()
    };
    runtime.enable_all().build()?.block_on(run(cli.command))
}

fn init_logs() {
    let filter = EnvFilter::try_from_env("AQS_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let logs = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr);
    if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        logs.init();
    } else {
        logs.json().flatten_event(true).init();
    }
}

fn worker_config() -> anyhow::Result<WorkerConfig> {
    let env = config::Environment::with_prefix("AQS_WORKER")
        .prefix_separator("__")
        .separator("__")
        .try_parsing(true)
        .ignore_empty(true);
    Ok(config::Config::builder().add_source(env).build()?.try_deserialize()?)
}

async fn run(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Server { config } => aqs_server::run(ServerConfig::load(config.as_deref())?).await,
        Command::Worker => aqs_worker::guard::run(worker_config()?).await,
        Command::WorkerPool { count } => worker_pool(count).await,
        Command::Migrate { database_url, service_role } => {
            Db::migrate(&database_url, service_role.as_deref()).await?;
            println!("schema is up to date");
            Ok(())
        }
        Command::Bootstrap { database_url, organization } => {
            let db = Db::connect(&database_url, 1).await.context("PostgreSQL")?;
            db.check_schema().await?;
            let key = new_key();
            let secret = NewSecret { prefix: &key.prefix, digest: &key.digest };
            db.create_organization(&organization, secret).await?;
            eprintln!("Organization key, shown only once:");
            println!("{}", key.token);
            Ok(())
        }
        Command::CreateBucket => {
            let env = config::Environment::with_prefix("AQS_STORAGE")
                .prefix_separator("__")
                .try_parsing(true)
                .ignore_empty(true);
            let cfg = config::Config::builder().add_source(env).build()?.try_deserialize()?;
            Objects::new(&cfg)?.create_bucket().await?;
            Ok(())
        }
        Command::Openapi => {
            println!("{}", aqs_server::api::openapi().to_pretty_json()?);
            Ok(())
        }
        Command::Healthcheck { internal_listen } => healthcheck(internal_listen),
        Command::WorkerEngine { .. } => unreachable!("handled before the runtime starts"),
    }
}

async fn worker_pool(count: usize) -> anyhow::Result<()> {
    let base: PathBuf = worker_config()?.spill_dir;
    let exe = std::env::current_exe()?;
    let mut workers = tokio::task::JoinSet::new();
    for n in 0..count {
        let mut child = tokio::process::Command::new(&exe)
            .arg("worker")
            .env("AQS_WORKER__SPILL_DIR", base.join(n.to_string()))
            .kill_on_drop(true)
            .spawn()?;
        workers.spawn(async move { child.wait().await });
    }
    tokio::select! {
        end = workers.join_next() => anyhow::bail!("a worker ended: {end:?}"),
        r = tokio::signal::ctrl_c() => Ok(r?),
    }
}

fn healthcheck(addr: SocketAddr) -> anyhow::Result<()> {
    let addr = if addr.ip().is_unspecified() { SocketAddr::from(([127, 0, 0, 1], addr.port())) } else { addr };
    let wait = Duration::from_secs(4);
    let mut s = TcpStream::connect_timeout(&addr, wait)?;
    s.set_read_timeout(Some(wait))?;
    s.write_all(b"GET /readyz HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
    let mut reply = String::new();
    s.read_to_string(&mut reply)?;
    anyhow::ensure!(reply.split_whitespace().nth(1) == Some("200"), "not ready: {reply}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use tracing::Instrument;

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn spawned_handler_keeps_http_request_span() {
        let buf = Buf::default();
        let make = {
            let buf = buf.clone();
            move || buf.clone()
        };
        let sub = tracing_subscriber::fmt().json().with_writer(make).finish();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        tracing::subscriber::with_default(sub, || {
            let span = tracing::info_span!("http_request", request_id = "req-42");
            let fut = span.in_scope(|| async { tracing::info!("mutating") }.in_current_span());
            rt.block_on(async move { tokio::spawn(fut).await.unwrap() });
        });
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("\"request_id\":\"req-42\""), "missing request_id span in {out}");
    }
}
