//! Makes sure that one server uses the database. Limits, places and the queue are in the memory
//! of the process, and at its start a server takes over every query that runs.

use aqs_store::{Db, ServerLock};
use std::time::{Duration, Instant};
use tokio::time::sleep;

const CHECK_EVERY: Duration = Duration::from_secs(5);

fn another_server() -> anyhow::Error {
    anyhow::anyhow!("another AQS server uses this database, and only one may run at a time; stop it first")
}

/// Takes the lock at the start. The server before this one may still be finishing its work.
pub async fn acquire(db: &Db, wait: Duration) -> anyhow::Result<ServerLock> {
    let until = Instant::now() + wait;
    let mut told = false;
    loop {
        if let Some(lock) = db.lock_for_server().await? {
            return Ok(lock);
        }
        if Instant::now() >= until {
            return Err(another_server());
        }
        if !told {
            tracing::warn!(wait_secs = wait.as_secs(), "another server uses this database, waiting for its end");
            told = true;
        }
        sleep(Duration::from_millis(200)).await;
    }
}

/// Keeps the lock, and takes it again when the connection was lost. Returns when another server
/// has taken it in the meantime: then this one must stop.
pub async fn keep(db: &Db, mut lock: ServerLock, wait: Duration) -> anyhow::Error {
    loop {
        while lock.check().await.is_ok() {
            sleep(CHECK_EVERY).await;
        }
        drop(lock);
        tracing::warn!("the connection that keeps other servers out was lost, connecting again");
        // PostgreSQL may not know yet that the old connection is gone, so wait here too. The time
        // in which it does not answer does not count: nobody else can start then.
        let mut taken_since = None;
        lock = loop {
            match db.lock_for_server().await {
                Ok(Some(lock)) => break lock,
                Ok(None) if taken_since.get_or_insert_with(Instant::now).elapsed() >= wait => return another_server(),
                Ok(None) => {}
                Err(_) => taken_since = None,
            }
            sleep(Duration::from_secs(1)).await;
        };
    }
}
