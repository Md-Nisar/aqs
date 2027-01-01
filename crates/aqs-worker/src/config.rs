use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Settings of one worker. They belong to the worker's own environment because they
/// must agree with the kernel limits of the container it runs in.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkerConfig {
    /// Unix socket the server listens on.
    pub socket: PathBuf,
    /// Kernel memory limit of this worker, in MiB. DuckDB gets 60% of it.
    pub memory_mb: u64,
    pub threads: u32,
    /// Network reader threads; DuckDB's default of 16 adds up quickly.
    pub async_threads: u32,
    pub spill_dir: PathBuf,
    pub spill_mb: u64,
    /// Path of the bundled `httpfs` extension.
    pub httpfs_extension: Option<PathBuf>,
    /// Outbound proxy (`host:port`), for object stores outside the worker network.
    pub http_proxy: Option<String>,
    /// Refuse to run if the kernel cannot enforce the process sandbox.
    pub require_sandbox: bool,
    /// Also refuse to run on a kernel without Landlock. Otherwise the worker only logs it
    /// and relies on the container to limit files.
    pub require_landlock: bool,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            socket: "/run/aqs/workers.sock".into(),
            memory_mb: 2048,
            threads: 2,
            async_threads: 4,
            spill_dir: "/spill".into(),
            spill_mb: 10_240,
            httpfs_extension: Some("/opt/aqs/extensions/httpfs.duckdb_extension".into()),
            http_proxy: None,
            require_sandbox: true,
            require_landlock: false,
        }
    }
}

impl WorkerConfig {
    /// `memory_limit` only covers DuckDB's buffer manager, so it sits well below the
    /// kernel limit and leaves room for everything DuckDB does not count.
    pub fn duckdb_memory_mb(&self) -> u64 {
        (self.memory_mb * 60 / 100).max(64)
    }
}
