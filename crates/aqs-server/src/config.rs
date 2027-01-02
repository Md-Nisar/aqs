use aqs_store::objects::ObjectConfig;
use serde::Deserialize;
use std::{collections::HashMap, net::SocketAddr, path::PathBuf, time::Duration};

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
    /// What an organization may set for its projects at most.
    pub max_limits: aqs_core::MaxLimits,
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
    /// How long a server waits for another one on the same database to end, before it gives up.
    pub lock_wait_secs: u64,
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
    /// A client has this long to read an answer, and a second more for every
    /// `min_bytes_per_second` it has read.
    pub read_grace_secs: u64,
    pub min_bytes_per_second: u64,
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
    /// And one that is slower than this on average, after the idle timeout as a start.
    pub min_bytes_per_second: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    pub sql_text_secs: u64,
    pub idempotency_secs: u64,
    /// Time between deleting a dataset and deleting its objects.
    pub dataset_grace_secs: u64,
    /// How long a replaced version can be restored. Then its files are deleted.
    pub replaced_versions_secs: u64,
    /// How long the store may take to finish a write that was cut off. Unfinished objects
    /// are deleted after that.
    pub write_grace_secs: u64,
    pub sweep_every_secs: u64,
}

impl RetentionConfig {
    pub fn write_grace(&self) -> time::Duration {
        time::Duration::seconds(i64::try_from(self.write_grace_secs).unwrap_or(i64::MAX))
    }

    /// Queries may still be reading a version when it is replaced, as with a deleted dataset.
    pub fn replaced_versions(&self) -> time::Duration {
        time::Duration::seconds(self.replaced_versions_secs.max(self.dataset_grace_secs) as i64)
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
            max_limits: Default::default(),
            trust_forwarded_for: false,
            shutdown_grace_secs: 15,
        }
    }
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self { url: String::new(), max_connections: 20, lock_wait_secs: 30 }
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
            read_grace_secs: 30,
            min_bytes_per_second: 64 << 10,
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
            min_bytes_per_second: 64 << 10,
        }
    }
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            sql_text_secs: 30 * 24 * 3600,
            idempotency_secs: 24 * 3600,
            dataset_grace_secs: 2 * 3600,
            replaced_versions_secs: 7 * 24 * 3600,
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
        Self::from_sources(file, std::env::vars().collect())
    }

    fn from_sources(file: Option<&str>, vars: HashMap<String, String>) -> anyhow::Result<Self> {
        let mut b = config::Config::builder();
        if let Some(f) = file {
            b = b.add_source(config::File::with_name(f));
        }
        let env = config::Environment::with_prefix("AQS")
            .prefix_separator("_")
            .separator("__")
            .ignore_empty(true)
            // Variables that other subcommands read.
            .source(Some(
                vars.into_iter()
                    .filter(|(k, _)| !["AQS_CONFIG", "AQS_OWNER_DATABASE_URL", "AQS_LOG"].contains(&k.as_str()))
                    .filter(|(k, _)| !k.starts_with("AQS_WORKER__") && !k.starts_with("AQS_TEST"))
                    .collect(),
            ));
        let cfg: Self = b.add_source(env).build()?.try_deserialize()?;
        anyhow::ensure!(!cfg.database.url.is_empty(), "AQS_DATABASE__URL is not set");
        anyhow::ensure!(!cfg.storage.bucket.is_empty(), "AQS_STORAGE__BUCKET is not set");
        let margin = cfg.execution.url_ttl_secs > 3600 + 60;
        anyhow::ensure!(margin, "execution.url_ttl_secs must be longer than the longest query (1 hour) plus a minute");
        let longest = cfg.retention.replaced_versions_secs.max(cfg.retention.dataset_grace_secs);
        anyhow::ensure!(longest <= 100 * 366 * 24 * 3600, "retention times are limited to 100 years");
        Ok(cfg)
    }

    pub fn cancel_grace(&self) -> Duration {
        Duration::from_millis(self.execution.cancel_grace_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(vars: &[(&str, &str)]) -> anyhow::Result<ServerConfig> {
        let base = [("AQS_DATABASE__URL", "postgres://x"), ("AQS_STORAGE__BUCKET", "b")];
        let all = base.iter().chain(vars).map(|(k, v)| ((*k).to_owned(), (*v).to_owned()));
        ServerConfig::from_sources(None, all.collect())
    }

    #[test]
    fn text_that_looks_like_a_number_stays_as_it_is() {
        let c = load(&[
            ("AQS_STORAGE__ACCESS_KEY_ID", "000123"),
            ("AQS_STORAGE__SECRET_ACCESS_KEY", "1e5"),
            ("AQS_STORAGE__BUCKET", "0042"),
            ("AQS_SECRETS__MASTER_KEY", &"12".repeat(32)),
        ])
        .unwrap();
        assert_eq!(c.storage.access_key_id, "000123");
        assert_eq!(c.storage.secret_access_key, "1e5");
        assert_eq!((c.storage.bucket, c.secrets.master_key), ("0042".into(), "12".repeat(32)));
    }

    #[test]
    fn numbers_and_flags_are_read_and_mistakes_are_refused() {
        let c = load(&[
            ("AQS_EXECUTION__WARM_SECS", "7"),
            ("AQS_TRUST_FORWARDED_FOR", "true"),
            ("AQS_STORAGE__ALLOW_HTTP", "true"),
            ("AQS_LISTEN", "127.0.0.1:1"),
            ("AQS_STORAGE__ENDPOINT", ""),
        ])
        .unwrap();
        assert!(c.execution.warm_secs == 7 && c.trust_forwarded_for && c.storage.allow_http);
        assert_eq!((c.listen.port(), c.storage.endpoint.as_str()), (1, ""));
        for (k, v) in [
            ("AQS_EXECUTION__WARM_SECS", "soon"),
            ("AQS_EXECUTION__WARN_SECS", "7"),
            ("AQS_EXECUTION__URL_TTL_SECS", "60"),
            ("AQS_DATABASE__URL", ""),
        ] {
            assert!(load(&[(k, v)]).is_err(), "{k}={v}");
        }
    }
}
