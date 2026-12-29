use aqs_store::objects::ObjectConfig;
use serde::Deserialize;
use std::{net::SocketAddr, path::PathBuf, time::Duration};

/// Server settings: defaults, then an optional TOML file, then `AQS_` environment
/// variables with `__` between levels, for example `AQS_STORAGE__BUCKET`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    /// Metrics and readiness. Never expose this one.
    pub internal_listen: SocketAddr,
    pub worker_socket: PathBuf,
    pub database: DatabaseConfig,
    pub storage: ObjectConfig,
    pub secrets: SecretConfig,
    pub execution: ExecutionConfig,
    pub results: ResultConfig,
    pub uploads: UploadConfig,
    pub retention: RetentionConfig,
    /// Take the client address from `X-Forwarded-For`. Only behind a trusted proxy.
    pub trust_forwarded_for: bool,
    pub shutdown_grace_secs: u64,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseConfig {
    /// URL of the service role, not of the schema owner.
    pub url: String,
    pub max_connections: u32,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretConfig {
    /// 32 random bytes in hex. Encrypts SQL text and signs cursors.
    pub master_key: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExecutionConfig {
    pub max_workers: usize,
    /// How long an idle worker stays bound to its project.
    pub warm_secs: u64,
    /// Time between an interrupt and a kill.
    pub cancel_grace_ms: u64,
    /// Lifetime of the read-only URLs a worker receives.
    pub url_ttl_secs: u64,
    pub ingest_timeout_secs: u64,
    pub max_files_per_binding: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResultConfig {
    /// Results up to this size are stored with the query and returned at once.
    pub inline_bytes: usize,
    pub segment_bytes: usize,
    pub page_bytes: usize,
    pub ttl_secs: u64,
    pub cache_bytes: u64,
    /// Reads of results that are not stored inline. Each holds up to one segment.
    pub max_concurrent_reads: usize,
    pub max_concurrent_reads_per_project: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UploadConfig {
    pub max_file_bytes: u64,
    /// Uploads that no version used are deleted after this time.
    pub pending_ttl_secs: u64,
    /// Each upload holds up to 24 MB in memory.
    pub max_concurrent: usize,
    pub max_concurrent_per_project: usize,
    /// An upload that sends nothing for this long is ended.
    pub idle_timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    pub sql_text_secs: u64,
    pub idempotency_secs: u64,
    /// Time between deleting a dataset and deleting its objects.
    pub dataset_grace_secs: u64,
    /// How long the store may take to finish a write that was cut off. Unfinished objects
    /// are deleted after that.
    pub write_grace_secs: u64,
    pub sweep_every_secs: u64,
}

impl RetentionConfig {
    pub fn write_grace(&self) -> time::Duration {
        time::Duration::seconds(i64::try_from(self.write_grace_secs).unwrap_or(i64::MAX))
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: ([0, 0, 0, 0], 8080).into(),
            internal_listen: ([127, 0, 0, 1], 9090).into(),
            worker_socket: "/run/aqs/workers.sock".into(),
            database: Default::default(),
            storage: Default::default(),
            secrets: Default::default(),
            execution: Default::default(),
            results: Default::default(),
            uploads: Default::default(),
            retention: Default::default(),
            trust_forwarded_for: false,
            shutdown_grace_secs: 15,
        }
    }
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self { url: String::new(), max_connections: 20 }
    }
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            max_workers: 256,
            warm_secs: 180,
            cancel_grace_ms: 2000,
            url_ttl_secs: 7200,
            ingest_timeout_secs: 3600,
            max_files_per_binding: 10_000,
        }
    }
}

impl Default for ResultConfig {
    fn default() -> Self {
        Self {
            inline_bytes: 1 << 20,
            segment_bytes: 16 << 20,
            page_bytes: 4 << 20,
            ttl_secs: 24 * 3600,
            cache_bytes: 256 << 20,
            max_concurrent_reads: 32,
            max_concurrent_reads_per_project: 8,
        }
    }
}

impl Default for UploadConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: 10 << 30,
            pending_ttl_secs: 24 * 3600,
            max_concurrent: 32,
            max_concurrent_per_project: 8,
            idle_timeout_secs: 30,
        }
    }
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            sql_text_secs: 30 * 24 * 3600,
            idempotency_secs: 24 * 3600,
            dataset_grace_secs: 2 * 3600,
            write_grace_secs: 60,
            sweep_every_secs: 60,
        }
    }
}

impl std::fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DatabaseConfig(..)")
    }
}

impl std::fmt::Debug for SecretConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretConfig(..)")
    }
}

impl ServerConfig {
    pub fn load(file: Option<&str>) -> anyhow::Result<Self> {
        let mut b = config::Config::builder();
        if let Some(f) = file {
            b = b.add_source(config::File::with_name(f));
        }
        let env = config::Environment::with_prefix("AQS")
            .prefix_separator("_")
            .separator("__")
            .try_parsing(true)
            .ignore_empty(true)
            // Variables that other subcommands read.
            .source(Some(
                std::env::vars()
                    .filter(|(k, _)| !["AQS_CONFIG", "AQS_OWNER_DATABASE_URL", "AQS_LOG"].contains(&k.as_str()))
                    .filter(|(k, _)| !k.starts_with("AQS_WORKER__") && !k.starts_with("AQS_TEST"))
                    .collect(),
            ));
        let cfg: Self = b.add_source(env).build()?.try_deserialize()?;
        anyhow::ensure!(!cfg.database.url.is_empty(), "AQS_DATABASE__URL is not set");
        anyhow::ensure!(!cfg.storage.bucket.is_empty(), "AQS_STORAGE__BUCKET is not set");
        let margin = cfg.execution.url_ttl_secs > 3600 + 60;
        anyhow::ensure!(margin, "execution.url_ttl_secs must be longer than the longest query (1 hour) plus a minute");
        Ok(cfg)
    }

    pub fn cancel_grace(&self) -> Duration {
        Duration::from_millis(self.execution.cancel_grace_ms)
    }
}
