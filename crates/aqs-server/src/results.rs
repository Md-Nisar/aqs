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
    datatypes::{DataType, Field, SchemaRef, TimeUnit},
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
const MANIFEST_CACHE: u64 = 16 << 20;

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
        // DuckDB produces batches of 2,048 rows; combine only small runs up to ROWS_PER_BATCH
        // instead of concatenating the entire segment at once (which doubles peak memory).
        let mut pending: Vec<RecordBatch> = Vec::new();
        let mut pending_rows = 0usize;
        let flush_pending = |w: &mut StreamWriter<Vec<u8>>, pending: &mut Vec<RecordBatch>, rows: &mut usize| {
            if pending.is_empty() {
                return Ok(());
            }
            if pending.len() == 1 {
                w.write(&pending.pop().expect("len == 1"))?;
            } else {
                let chunk = concat_batches(schema, pending.iter())?;
                pending.clear();
                w.write(&chunk)?;
            }
            *rows = 0;
            Ok::<_, arrow::error::ArrowError>(())
        };
        for batch in batches {
            let mut at = 0;
            while at < batch.num_rows() {
                let space = ROWS_PER_BATCH.saturating_sub(pending_rows);
                let n = space.min(batch.num_rows() - at);
                if n == batch.num_rows() && at == 0 {
                    pending.push(batch.clone());
                } else {
                    pending.push(batch.slice(at, n));
                }
                pending_rows += n;
                at += n;
                if pending_rows >= ROWS_PER_BATCH {
                    flush_pending(&mut w, &mut pending, &mut pending_rows)?;
                }
            }
        }
        flush_pending(&mut w, &mut pending, &mut pending_rows)?;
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
pub fn batch_bytes(b: &RecordBatch) -> usize {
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
            // Compressed data says nothing about the memory that each reader needs.
            let small = self.pending_bytes <= self.inline_bytes;
            let data = self.encode(schema).await?;
            if small && data.len() <= self.inline_bytes {
                let bytes = data.len() as u64;
                return Ok(Written { body: ResultBody::Inline(data), rows, segments: 0, bytes });
            }
            let key = format!("{}{:05}.arrow", self.prefix, 0);
            self.wrote = true;
            let stored = self.objects.put(&key, data).await?;
            self.segments.push(Segment { key, rows, bytes: stored.size });
        } else if !self.pending.is_empty() {
            self.flush(schema).await?;
        }
        let manifest = Manifest { version: 1, query_id, columns: columns(schema), segments: self.segments };
        let key = format!("{}manifest.json", self.prefix);
        self.wrote = true;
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
        let bytes = batch_bytes(&batch);
        // Before, not after: a segment is never larger than this, except for a single batch.
        if !self.pending.is_empty() && self.pending_bytes.saturating_add(bytes) > self.segment_bytes {
            self.flush(&schema).await?;
        }
        self.rows += batch.num_rows() as u64;
        self.pending_bytes = self.pending_bytes.saturating_add(bytes);
        self.pending.push(batch);
        if self.pending_bytes >= self.segment_bytes {
            self.flush(&schema).await?;
        }
        Ok(())
    }
}

/// Published column types, in DuckDB's spelling.
pub fn columns(schema: &SchemaRef) -> Vec<ColumnInfo> {
    // The database cannot store NUL characters, and nested types name their fields.
    let clean = |s: &str| s.replace('\0', "\u{fffd}");
    let column = |f: &Arc<Field>| ColumnInfo { name: clean(f.name()), data_type: clean(&type_name(f.data_type())) };
    schema.fields().iter().map(column).collect()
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
                let rows = s.1.iter().map(|b| b.get_array_memory_size()).sum::<usize>();
                u32::try_from(rows + s.0.fields().size()).unwrap_or(u32::MAX)
            })
            .time_to_idle(std::time::Duration::from_secs(300))
            .build();
        let manifests = moka::future::Cache::builder()
            .max_capacity(MANIFEST_CACHE)
            .weigher(|_, m: &Arc<Manifest>| {
                let bytes = aqs_core::columns_size(&m.columns) + 200 * (1 + m.segments.len());
                u32::try_from(bytes).unwrap_or(u32::MAX)
            })
            .build();
        Self { objects, secrets, segments, manifests }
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
    /// `inline` is the data of a result that is kept in the database.
    pub async fn page(
        &self,
        query: Uuid,
        row: &ResultRow,
        inline: Option<Vec<u8>>,
        cursor: Option<&str>,
        limit: u64,
    ) -> Result<Page, AqsError> {
        let at = match cursor {
            Some(c) => self.secrets.open_cursor(query, c)?,
            None => Cursor { query, segment: 0, row: 0 },
        };
        let gone = || AqsError::new(ErrorCode::ResultExpired, "the result has expired; run the query again");
        if row.purged_at.is_some() || row.expires_at <= time::OffsetDateTime::now_utc() {
            return Err(gone());
        }
        let (rows, segments) = if let Some(data) = inline {
            let rows = tokio::task::spawn_blocking(move || rows_of(&data)).await.map_err(encode_error)??;
            (rows, 1)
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
        Ok(self.secrets.seal_cursor(&Cursor { row: at.row.saturating_add(rows), ..at }))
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

#[cfg(test)]
mod tests {
    use super::*;
    use arrow::array::Int64Array;

    #[test]
    fn encode_ipc_chunks_without_losing_rows() {
        let batch = |start: i64, len: usize| {
            RecordBatch::try_from_iter([("id", Arc::new(Int64Array::from_iter_values(start..start + len as i64)) as _)])
                .unwrap()
        };
        let batches = vec![batch(0, 1000), batch(1000, 10_000), batch(11_000, 20_000), batch(31_000, 500)];
        let schema = batches[0].schema();
        let bytes = encode_ipc(&schema, &batches).unwrap();
        let decoded = rows_of(&bytes).unwrap();
        let total: usize = decoded.1.iter().map(RecordBatch::num_rows).sum();
        assert_eq!(total, 31_500);
        let first = decoded.1[0].column(0).as_any().downcast_ref::<Int64Array>().unwrap();
        assert_eq!(first.value(0), 0);
        let last_batch = decoded.1.last().unwrap().column(0).as_any().downcast_ref::<Int64Array>().unwrap();
        assert_eq!(last_batch.value(last_batch.len() - 1), 31_499);
    }
}
