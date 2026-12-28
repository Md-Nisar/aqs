//! Stored results: written once while the query runs, then paged through without ever
//! running the query again.

use crate::{
    config::ResultConfig,
    secrets::{Cursor, Secrets},
    stream::BatchSink,
};
use aqs_core::{AqsError, ColumnInfo, ErrorCode};
use aqs_store::{
    Objects,
    queries::{ResultBody, ResultRow},
};
use arrow::{
    array::RecordBatch,
    compute::concat_batches,
    datatypes::{DataType, SchemaRef, TimeUnit},
    ipc::{
        CompressionType,
        reader::StreamReader,
        writer::{IpcWriteOptions, StreamWriter},
    },
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

const ROWS_PER_BATCH: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Segment {
    pub key: String,
    pub rows: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub query_id: Uuid,
    pub columns: Vec<ColumnInfo>,
    pub segments: Vec<Segment>,
}

fn encode_error(e: impl std::fmt::Display) -> AqsError {
    tracing::error!(error = %e, "cannot encode a result");
    AqsError::internal()
}

fn encode_ipc(schema: &SchemaRef, batches: &[RecordBatch]) -> Result<Vec<u8>, AqsError> {
    let write = || -> Result<Vec<u8>, arrow::error::ArrowError> {
        let options = IpcWriteOptions::default().try_with_compression(Some(CompressionType::ZSTD))?;
        let mut w = StreamWriter::try_new_with_options(Vec::new(), schema, options)?;
        // DuckDB produces batches of 2,048 rows, too small to compress or store well.
        let all = concat_batches(schema, batches)?;
        let mut at = 0;
        while at < all.num_rows() {
            let n = ROWS_PER_BATCH.min(all.num_rows() - at);
            w.write(&all.slice(at, n))?;
            at += n;
        }
        w.into_inner()
    };
    write().map_err(encode_error)
}

/// Collects batches and writes a segment whenever enough data has arrived.
pub struct ResultSink {
    objects: Objects,
    /// Key prefix of this attempt's objects, ending in `/`.
    prefix: String,
    inline_bytes: usize,
    segment_bytes: usize,
    pending: Vec<RecordBatch>,
    pending_bytes: usize,
    segments: Vec<Segment>,
    rows: u64,
    wrote: bool,
}

/// Bytes that belong to the batch itself. Its buffers are slices of whole messages, which
/// `get_array_memory_size` would count once per column.
fn batch_bytes(b: &RecordBatch) -> usize {
    b.columns().iter().map(|c| c.to_data().get_slice_memory_size().unwrap_or_else(|_| c.get_array_memory_size())).sum()
}

pub struct Written {
    pub body: ResultBody,
    pub rows: u64,
    pub segments: usize,
    pub bytes: u64,
}

impl ResultSink {
    pub fn new(objects: Objects, prefix: String, cfg: &ResultConfig) -> Self {
        Self {
            objects,
            prefix,
            inline_bytes: cfg.inline_bytes,
            segment_bytes: cfg.segment_bytes,
            pending: vec![],
            pending_bytes: 0,
            segments: vec![],
            rows: 0,
            wrote: false,
        }
    }

    /// Whether anything may be in the store, also from a write that did not finish.
    pub fn wrote_objects(&self) -> bool {
        self.wrote
    }

    async fn encode(&mut self, schema: &SchemaRef) -> Result<Vec<u8>, AqsError> {
        let batches = std::mem::take(&mut self.pending);
        self.pending_bytes = 0;
        let schema = schema.clone();
        tokio::task::spawn_blocking(move || encode_ipc(&schema, &batches)).await.map_err(encode_error)?
    }

    async fn flush(&mut self, schema: &SchemaRef) -> Result<(), AqsError> {
        let rows = self.pending.iter().map(|b| b.num_rows() as u64).sum();
        let data = self.encode(schema).await?;
        let key = format!("{}{:05}.arrow", self.prefix, self.segments.len());
        self.wrote = true;
        let stored = self.objects.put(&key, data).await?;
        self.segments.push(Segment { key, rows, bytes: stored.size });
        Ok(())
    }

    /// Stores what is left: inline when everything fits in one page, else as a last
    /// segment followed by the manifest.
    pub async fn finish(mut self, query_id: Uuid, schema: &SchemaRef) -> Result<Written, AqsError> {
        let rows = self.rows;
        if self.segments.is_empty() {
            let data = self.encode(schema).await?;
            if data.len() <= self.inline_bytes {
                let bytes = data.len() as u64;
                return Ok(Written { body: ResultBody::Inline(data), rows, segments: 0, bytes });
            }
            let key = format!("{}{:05}.arrow", self.prefix, 0);
            let stored = self.objects.put(&key, data).await?;
            self.segments.push(Segment { key, rows, bytes: stored.size });
        } else if !self.pending.is_empty() {
            self.flush(schema).await?;
        }
        let manifest = Manifest { version: 1, query_id, columns: columns(schema), segments: self.segments };
        let key = format!("{}manifest.json", self.prefix);
        self.objects.put(&key, serde_json::to_vec(&manifest).map_err(encode_error)?).await?;
        Ok(Written {
            body: ResultBody::Manifest(key),
            rows,
            segments: manifest.segments.len(),
            bytes: manifest.segments.iter().map(|s| s.bytes).sum(),
        })
    }
}

impl BatchSink for ResultSink {
    async fn batch(&mut self, batch: RecordBatch) -> Result<(), AqsError> {
        let schema = batch.schema();
        self.rows += batch.num_rows() as u64;
        self.pending_bytes += batch_bytes(&batch);
        self.pending.push(batch);
        if self.pending_bytes >= self.segment_bytes {
            self.flush(&schema).await?;
        }
        Ok(())
    }
}

/// Published column types, in DuckDB's spelling.
pub fn columns(schema: &SchemaRef) -> Vec<ColumnInfo> {
    schema.fields().iter().map(|f| ColumnInfo { name: f.name().clone(), data_type: type_name(f.data_type()) }).collect()
}

fn type_name(t: &DataType) -> String {
    use DataType::*;
    match t {
        Null => "NULL".into(),
        Boolean => "BOOLEAN".into(),
        Int8 => "TINYINT".into(),
        Int16 => "SMALLINT".into(),
        Int32 => "INTEGER".into(),
        Int64 => "BIGINT".into(),
        UInt8 => "UTINYINT".into(),
        UInt16 => "USMALLINT".into(),
        UInt32 => "UINTEGER".into(),
        UInt64 => "UBIGINT".into(),
        Float16 | Float32 => "FLOAT".into(),
        Float64 => "DOUBLE".into(),
        Decimal32(p, s) | Decimal64(p, s) | Decimal128(p, s) | Decimal256(p, s) => format!("DECIMAL({p},{s})"),
        Utf8 | LargeUtf8 | Utf8View => "VARCHAR".into(),
        Binary | LargeBinary | BinaryView | FixedSizeBinary(_) => "BLOB".into(),
        Date32 | Date64 => "DATE".into(),
        Time32(_) | Time64(_) => "TIME".into(),
        Timestamp(TimeUnit::Second, None) => "TIMESTAMP_S".into(),
        Timestamp(TimeUnit::Millisecond, None) => "TIMESTAMP_MS".into(),
        Timestamp(TimeUnit::Microsecond, None) => "TIMESTAMP".into(),
        Timestamp(TimeUnit::Nanosecond, None) => "TIMESTAMP_NS".into(),
        Timestamp(_, Some(_)) => "TIMESTAMP WITH TIME ZONE".into(),
        Interval(_) | Duration(_) => "INTERVAL".into(),
        List(f) | LargeList(f) | ListView(f) | LargeListView(f) => format!("{}[]", type_name(f.data_type())),
        FixedSizeList(f, n) => format!("{}[{n}]", type_name(f.data_type())),
        Struct(fields) => {
            let inner: Vec<_> = fields.iter().map(|f| format!("{} {}", f.name(), type_name(f.data_type()))).collect();
            format!("STRUCT({})", inner.join(", "))
        }
        Map(entries, _) => match entries.data_type() {
            Struct(kv) if kv.len() == 2 => {
                format!("MAP({}, {})", type_name(kv[0].data_type()), type_name(kv[1].data_type()))
            }
            _ => "MAP".into(),
        },
        Dictionary(_, v) => type_name(v),
        RunEndEncoded(_, v) => type_name(v.data_type()),
        Union(..) => "UNION".into(),
    }
}

/// One page of a stored result.
pub struct Page {
    pub batches: Vec<RecordBatch>,
    pub schema: SchemaRef,
    pub rows: u64,
    pub next: Option<String>,
}

type SegmentRows = Arc<(SchemaRef, Vec<RecordBatch>)>;

/// Reads pages, with a bounded cache of decoded segments in front of the store.
#[derive(Clone)]
pub struct ResultReader {
    objects: Objects,
    secrets: Secrets,
    segments: moka::future::Cache<String, SegmentRows>,
    manifests: moka::future::Cache<String, Arc<Manifest>>,
}

impl ResultReader {
    pub fn new(objects: Objects, secrets: Secrets, cache_bytes: u64) -> Self {
        let segments = moka::future::Cache::builder()
            .max_capacity(cache_bytes)
            .weigher(|_, s: &SegmentRows| {
                s.1.iter().map(|b| b.get_array_memory_size()).sum::<usize>().try_into().unwrap_or(u32::MAX)
            })
            .time_to_idle(std::time::Duration::from_secs(300))
            .build();
        Self { objects, secrets, segments, manifests: moka::future::Cache::new(1000) }
    }

    async fn segment(&self, key: &str) -> Result<SegmentRows, AqsError> {
        let load = async {
            let data = self.objects.get(key).await?;
            tokio::task::spawn_blocking(move || rows_of(&data)).await.map_err(encode_error)?
        };
        self.segments.try_get_with_by_ref(key, load).await.map_err(|e: Arc<AqsError>| (*e).clone())
    }

    async fn manifest(&self, key: &str) -> Result<Arc<Manifest>, AqsError> {
        let load = async {
            let data = self.objects.get(key).await?;
            serde_json::from_slice(&data).map(Arc::new).map_err(encode_error)
        };
        self.manifests.try_get_with_by_ref(key, load).await.map_err(|e: Arc<AqsError>| (*e).clone())
    }

    /// Up to `limit` rows from the cursor on. A page never crosses a segment, so it can
    /// be shorter than `limit` while more rows follow; only `next` says it is the last.
    pub async fn page(&self, query: Uuid, row: &ResultRow, cursor: Option<&str>, limit: u64) -> Result<Page, AqsError> {
        let at = match cursor {
            Some(c) => self.secrets.open_cursor(query, c)?,
            None => Cursor { query, segment: 0, row: 0 },
        };
        let gone = || AqsError::new(ErrorCode::ResultExpired, "the result has expired; run the query again");
        if row.purged_at.is_some() || row.expires_at <= time::OffsetDateTime::now_utc() {
            return Err(gone());
        }
        let (rows, segments) = if let Some(data) = &row.inline_data {
            (rows_of(data)?, 1)
        } else {
            let manifest = self.manifest(row.manifest_key.as_deref().ok_or_else(gone)?).await?;
            let segment = manifest
                .segments
                .get(at.segment as usize)
                .ok_or_else(|| AqsError::invalid("the cursor is past the end of the result"))?;
            (self.segment(&segment.key).await?, manifest.segments.len())
        };
        let total: u64 = rows.1.iter().map(|b| b.num_rows() as u64).sum();
        let end = at.row.saturating_add(limit).min(total);
        let next = if end < total {
            Some(Cursor { row: end, ..at })
        } else if (at.segment as usize) + 1 < segments {
            Some(Cursor { query, segment: at.segment + 1, row: 0 })
        } else {
            None
        };
        Ok(Page {
            batches: slice(&rows.1, at.row, end),
            schema: rows.0.clone(),
            rows: end.saturating_sub(at.row),
            next: next.map(|c| self.secrets.seal_cursor(&c)),
        })
    }

    /// Moves the end of a page back after the encoder stopped early.
    pub fn cursor_after(&self, query: Uuid, cursor: Option<&str>, rows: u64) -> Result<String, AqsError> {
        let at = match cursor {
            Some(c) => self.secrets.open_cursor(query, c)?,
            None => Cursor { query, segment: 0, row: 0 },
        };
        Ok(self.secrets.seal_cursor(&Cursor { row: at.row + rows, ..at }))
    }
}

fn rows_of(data: &[u8]) -> Result<SegmentRows, AqsError> {
    let reader = StreamReader::try_new(data, None).map_err(encode_error)?;
    let schema = reader.schema();
    Ok(Arc::new((schema, reader.collect::<Result<_, _>>().map_err(encode_error)?)))
}

fn slice(batches: &[RecordBatch], from: u64, to: u64) -> Vec<RecordBatch> {
    let mut out = vec![];
    let mut start = 0u64;
    for b in batches {
        let end = start + b.num_rows() as u64;
        let (lo, hi) = (from.max(start), to.min(end));
        if lo < hi {
            out.push(b.slice((lo - start) as usize, (hi - lo) as usize));
        }
        start = end;
    }
    out
}

pub fn arrow_stream(page: &Page) -> Result<Vec<u8>, AqsError> {
    let write = || -> Result<Vec<u8>, arrow::error::ArrowError> {
        let mut w = StreamWriter::try_new(Vec::new(), &page.schema)?;
        for b in &page.batches {
            w.write(b)?;
        }
        w.into_inner()
    };
    write().map_err(encode_error)
}
