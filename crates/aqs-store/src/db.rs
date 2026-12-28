use aqs_core::{AqsError, ErrorCode};
use sqlx::{
    PgPool, Postgres, Transaction,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use std::{str::FromStr, time::Duration};
use uuid::Uuid;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

pub type Tx = Transaction<'static, Postgres>;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Db(#[from] sqlx::Error),
    #[error("object storage: {0}")]
    Objects(#[from] object_store::Error),
    #[error("stored data is not readable: {0}")]
    Corrupt(String),
    #[error(transparent)]
    App(#[from] AqsError),
}

pub type StoreResult<T> = Result<T, StoreError>;

impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        StoreError::Corrupt(e.to_string())
    }
}

impl StoreError {
    /// The dependency is down, as opposed to the request being wrong.
    pub fn is_unavailable(&self) -> bool {
        match self {
            StoreError::Db(e) => match e {
                sqlx::Error::Io(_)
                | sqlx::Error::Tls(_)
                | sqlx::Error::PoolTimedOut
                | sqlx::Error::PoolClosed
                | sqlx::Error::WorkerCrashed
                | sqlx::Error::Protocol(_) => true,
                // Connection exceptions, shutdown and start-up, too many connections.
                sqlx::Error::Database(d) => d
                    .code()
                    .is_some_and(|c| c.starts_with("08") || c.starts_with("57P") || c == "53300"),
                _ => false,
            },
            StoreError::Objects(e) => !matches!(e, object_store::Error::NotFound { .. }),
            _ => false,
        }
    }

    fn is_unique_violation(&self) -> bool {
        matches!(self, StoreError::Db(sqlx::Error::Database(d)) if d.is_unique_violation())
    }

    /// Names the thing that already exists when a uniqueness rule was broken.
    pub fn or_conflict(self, message: &str) -> StoreError {
        if self.is_unique_violation() {
            AqsError::new(ErrorCode::Conflict, message).into()
        } else {
            self
        }
    }
}

impl From<StoreError> for AqsError {
    fn from(e: StoreError) -> Self {
        if e.is_unavailable() {
            tracing::error!(error = %e, "dependency unavailable");
            let code = match e {
                StoreError::Objects(_) => ErrorCode::StorageUnavailable,
                _ => ErrorCode::Unavailable,
            };
            return AqsError::new(code, "a dependency is temporarily unavailable, try again").retry_after(2);
        }
        match e {
            StoreError::App(e) => e,
            e => {
                tracing::error!(error = %e, "store failure");
                AqsError::internal()
            }
        }
    }
}

/// What row-level security lets a transaction see.
#[derive(Debug, Clone, Copy)]
pub enum Scope {
    Project(Uuid),
    System,
}

#[derive(Clone)]
pub struct Db {
    pool: PgPool,
}

impl Db {
    pub async fn connect(url: &str, max_connections: u32) -> StoreResult<Self> {
        let options = PgConnectOptions::from_str(url)?
            .application_name("aqs-server")
            .options([("statement_timeout", "15s"), ("idle_in_transaction_session_timeout", "30s")]);
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(3))
            .connect_with(options)
            .await?;
        Ok(Self { pool })
    }

    /// Refuses roles that would silently switch row-level security off.
    pub async fn check_role(&self) -> StoreResult<()> {
        let bypass = sqlx::query_scalar!(
            r#"SELECT (rolsuper OR rolbypassrls) AS "bypass!" FROM pg_roles WHERE rolname = current_user"#
        )
        .fetch_one(&self.pool)
        .await?;
        if bypass {
            return Err(AqsError::invalid(
                "the database role is a superuser or has BYPASSRLS, which disables project isolation; use the service role",
            )
            .into());
        }
        Ok(())
    }

    /// Refuses to run against a schema older or newer than this build.
    pub async fn check_schema(&self) -> StoreResult<()> {
        let have = sqlx::query_scalar::<_, i64>("SELECT version FROM _sqlx_migrations WHERE success ORDER BY version")
            .fetch_all(&self.pool)
            .await?;
        let want: Vec<i64> = MIGRATOR.iter().map(|m| m.version).collect();
        if have != want {
            return Err(AqsError::invalid(format!(
                "database schema is at {have:?} but this build needs {want:?}; run `aqs migrate`"
            ))
            .into());
        }
        Ok(())
    }

    pub async fn ping(&self) -> StoreResult<()> {
        sqlx::query("SELECT 1").execute(&self.pool).await?;
        Ok(())
    }

    pub async fn begin(&self, scope: Scope) -> StoreResult<Tx> {
        let mut tx = self.pool.begin().await?;
        let (project, scope) = match scope {
            Scope::Project(id) => (id.to_string(), ""),
            Scope::System => (String::new(), "system"),
        };
        sqlx::query("SELECT set_config('aqs.project_id', $1, true), set_config('aqs.scope', $2, true)")
            .bind(project)
            .bind(scope)
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }

    /// Applies migrations as the schema owner and grants the service role its rights.
    pub async fn migrate(owner_url: &str, service_role: Option<&str>) -> StoreResult<()> {
        let pool = PgPoolOptions::new().max_connections(1).connect(owner_url).await?;
        MIGRATOR
            .run(&pool)
            .await
            .map_err(|e| StoreError::Db(sqlx::Error::Migrate(Box::new(e))))?;
        if let Some(role) = service_role {
            sqlx::query("SELECT aqs_grant_service_role($1)").bind(role).execute(&pool).await?;
        }
        pool.close().await;
        Ok(())
    }
}
