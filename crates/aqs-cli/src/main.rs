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
use uuid::Uuid;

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
    /// List, create or revoke the keys of organizations. Nobody can do this through the API.
    OrgKey {
        /// The server's own database URL.
        #[arg(long, env = "AQS_DATABASE__URL", hide_env_values = true, global = true, default_value = "")]
        database_url: String,
        #[command(subcommand)]
        action: OrgKeyAction,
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

#[derive(Subcommand)]
enum OrgKeyAction {
    /// List the keys of all organizations.
    List,
    /// Create another key for an organization and print it.
    Create {
        /// ID of the organization, as listed.
        #[arg(long)]
        organization: Uuid,
        #[arg(long, default_value = "operator")]
        name: String,
    },
    /// Revoke a key. A running server refuses it after 10 seconds at most.
    Revoke {
        /// ID of the key, as listed.
        id: Uuid,
    },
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
    let env = config::Environment::with_prefix("AQS_WORKER").prefix_separator("__").separator("__").ignore_empty(true);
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
        Command::OrgKey { database_url, action } => {
            anyhow::ensure!(!database_url.is_empty(), "--database-url or AQS_DATABASE__URL is not set");
            let db = Db::connect(&database_url, 1).await.context("PostgreSQL")?;
            db.check_schema().await?;
            org_key(&db, action).await
        }
        Command::CreateBucket => {
            let env = config::Environment::with_prefix("AQS_STORAGE").prefix_separator("__").ignore_empty(true);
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

async fn org_key(db: &Db, action: OrgKeyAction) -> anyhow::Result<()> {
    match action {
        OrgKeyAction::List => {
            for k in db.list_org_keys().await? {
                let state = k.revoked_at.map_or("live".into(), |t| format!("revoked {}", t.date()));
                println!("{}  {}  {}  {}  {}  {state}", k.org_id, k.organization, k.id, k.name, k.created_at.date());
            }
        }
        OrgKeyAction::Create { organization, name } => {
            let key = new_key();
            let secret = NewSecret { prefix: &key.prefix, digest: &key.digest };
            let id = db.create_org_key(organization, &name, secret).await?;
            db.audit_operator(organization, "org_key.create", id).await?;
            eprintln!("Organization key {id}, shown only once:");
            println!("{}", key.token);
        }
        OrgKeyAction::Revoke { id } => {
            let organization = db.revoke_org_key(id).await?;
            db.audit_operator(organization, "org_key.revoke", id).await?;
            println!("revoked; a running server refuses it after 10 seconds at most");
        }
    }
    Ok(())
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
