//! Sandboxed execution. This is the only crate that links DuckDB.
//!
//! * [`guard`] is the small parent process: it connects to the server, starts the
//!   engine process, kills it on command and wipes its spill space.
//! * [`engine_main`] is the child: it confines itself, then runs one job at a time.
//! * [`engine`] wraps one locked DuckDB instance.
//! * [`policy`] checks customer SQL with DuckDB's own parser.

pub mod config;
pub mod engine;
pub mod engine_main;
pub mod guard;
pub mod policy;
pub mod sandbox;

pub use config::WorkerConfig;
