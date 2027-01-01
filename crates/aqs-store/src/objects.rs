//! Object storage. The server writes everything; workers only ever receive
//! short-lived, read-only URLs for single objects.

use crate::{StoreError, StoreResult};
use aqs_core::{AqsError, ErrorCode};
use bytes::Bytes;
use futures_util::{Stream, StreamExt, TryStreamExt};
use http::Method;
use object_store::{
    ObjectStore, ObjectStoreExt, PutPayload, WriteMultipart,
    aws::{AmazonS3, AmazonS3Builder},
    path::Path,
    signer::Signer,
};
use serde::{Deserialize, Serialize};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ObjectConfig {
    pub bucket: String,
    pub region: String,
    /// Empty for AWS itself.
    pub endpoint: String,
    /// The same store as workers reach it, when that differs from `endpoint`.
    pub worker_endpoint: String,
    /// Leave both empty to use the instance or web-identity credentials.
    pub access_key_id: String,
    pub secret_access_key: String,
    pub allow_http: bool,
}

impl Default for ObjectConfig {
    fn default() -> Self {
        Self {
            bucket: String::new(),
            region: "us-east-1".into(),
            endpoint: String::new(),
            worker_endpoint: String::new(),
            access_key_id: String::new(),
            secret_access_key: String::new(),
            allow_http: false,
        }
    }
}

impl std::fmt::Debug for ObjectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectConfig")
            .field("bucket", &self.bucket)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct Objects {
    store: Arc<AmazonS3>,
    signer: Arc<AmazonS3>,
}

#[derive(Debug, Clone)]
pub struct Stored {
    pub size: u64,
    pub etag: Option<String>,
}

fn build(cfg: &ObjectConfig, endpoint: &str) -> StoreResult<AmazonS3> {
    let mut b = AmazonS3Builder::from_env()
        .with_bucket_name(&cfg.bucket)
        .with_region(&cfg.region)
        .with_allow_http(cfg.allow_http);
    if !endpoint.is_empty() {
        b = b.with_endpoint(endpoint).with_virtual_hosted_style_request(false);
    }
    if !cfg.access_key_id.is_empty() {
        b = b.with_access_key_id(&cfg.access_key_id).with_secret_access_key(&cfg.secret_access_key);
    }
    Ok(b.build()?)
}

impl Objects {
    pub fn new(cfg: &ObjectConfig) -> StoreResult<Self> {
        let store = Arc::new(build(cfg, &cfg.endpoint)?);
        let signer =
            if cfg.worker_endpoint.is_empty() { store.clone() } else { Arc::new(build(cfg, &cfg.worker_endpoint)?) };
        Ok(Self { store, signer })
    }

    pub async fn put(&self, key: &str, data: Vec<u8>) -> StoreResult<Stored> {
        let size = data.len() as u64;
        let r = self.store.put(&Path::from(key), PutPayload::from(data)).await?;
        Ok(Stored { size, etag: r.e_tag })
    }

    /// Streams an upload in parts, without holding the file in memory. The sender may take `idle`,
    /// and a second more for every `rate` bytes, but never pause for longer than `idle`. Time
    /// that the store takes does not count.
    pub async fn put_stream<E: std::fmt::Display>(
        &self,
        key: &str,
        mut body: impl Stream<Item = Result<Bytes, E>> + Unpin,
        max_bytes: u64,
        idle: Duration,
        rate: u64,
    ) -> StoreResult<Stored> {
        let upload = self.store.put_multipart(&Path::from(key)).await?;
        let mut writer = WriteMultipart::new_with_chunk_size(upload, 8 << 20);
        let mut size = 0u64;
        let copy = async {
            let stalled = |_| AqsError::invalid("upload interrupted: no data arrived for too long, or too little");
            let mut waited = Duration::ZERO;
            loop {
                let left = (idle + Duration::from_secs(size / rate.max(1))).saturating_sub(waited);
                let started = Instant::now();
                let next = tokio::time::timeout(idle.min(left), body.next()).await.map_err(stalled)?;
                waited += started.elapsed();
                let Some(chunk) = next else { break };
                let chunk = chunk.map_err(|e| AqsError::invalid(format!("upload interrupted: {e}")))?;
                size += chunk.len() as u64;
                if size > max_bytes {
                    return Err(AqsError::new(
                        ErrorCode::PayloadTooLarge,
                        format!("files are limited to {max_bytes} bytes"),
                    )
                    .into());
                }
                writer.wait_for_capacity(2).await?;
                writer.put(chunk);
            }
            Ok::<_, StoreError>(())
        };
        if let Err(e) = copy.await {
            let _ = writer.abort().await;
            return Err(e);
        }
        if size == 0 {
            let _ = writer.abort().await;
            return Err(AqsError::invalid("the file is empty").into());
        }
        let r = writer.finish().await?;
        Ok(Stored { size, etag: r.e_tag })
    }

    /// A buffered, multipart writer for output of unknown size.
    pub fn writer(&self, key: &str) -> object_store::buffered::BufWriter {
        object_store::buffered::BufWriter::new(self.store.clone(), Path::from(key))
    }

    pub async fn get(&self, key: &str) -> StoreResult<Bytes> {
        Ok(self.store.get(&Path::from(key)).await?.bytes().await?)
    }

    /// Deletes one object, or everything below a key that ends in `/`.
    pub async fn delete(&self, key: &str) -> StoreResult<()> {
        if key.ends_with('/') {
            let list = self.store.list(Some(&Path::from(key))).map_ok(|m| m.location).boxed();
            self.store.delete_stream(list).try_for_each(|_| std::future::ready(Ok(()))).await?;
            return Ok(());
        }
        match self.store.delete(&Path::from(key)).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Read-only access to exactly these objects, for a limited time.
    pub async fn presign(&self, keys: &[String], ttl: Duration) -> StoreResult<Vec<String>> {
        let paths: Vec<Path> = keys.iter().map(|k| Path::from(k.as_str())).collect();
        let urls = self.signer.signed_urls(Method::GET, &paths, ttl).await?;
        Ok(urls.into_iter().map(String::from).collect())
    }

    /// For development stores. In production the bucket comes with its policies.
    pub async fn create_bucket(&self) -> StoreResult<()> {
        let url = self.store.signed_url(Method::PUT, &Path::default(), Duration::from_secs(60)).await?;
        let failed = |e: String| StoreError::App(AqsError::new(ErrorCode::StorageUnavailable, e));
        let r = reqwest::Client::new().put(url).send().await.map_err(|e| failed(e.without_url().to_string()))?;
        match r.status().as_u16() {
            // 409: it already exists.
            200 | 409 => self.check().await,
            s => Err(failed(format!("the store refused to create the bucket: HTTP {s}"))),
        }
    }

    pub async fn check(&self) -> StoreResult<()> {
        match self.store.head(&Path::from("aqs-health-check")).await {
            Ok(_) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}
