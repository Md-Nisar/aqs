//! Turns uploads into a dataset version. Customer files are hostile input, so they are
//! only opened inside a sandboxed worker that can read nothing else.

use crate::{
    app::{App, retry},
    pool::{BindFiles, Binding, Slot},
    stream::{self, BatchSink, NoSink},
};
use aqs_core::{AqsError, ErrorCode};
use aqs_protocol::{NamedFile, ToEngine};
use aqs_store::{
    datasets::{FinishedVersion, PendingVersion, VersionFile},
    records::Usage,
};
use arrow::array::RecordBatch;
use object_store::buffered::BufWriter;
use parquet::{
    arrow::AsyncArrowWriter,
    basic::{Compression, ZstdLevel},
    file::properties::WriterProperties,
};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const ROW_GROUP_ROWS: usize = 500_000;
/// A row group stays in memory until it is complete, so wide rows end it earlier.
const ROW_GROUP_BYTES: usize = 64 << 20;

#[derive(Clone)]
pub struct IngestJob {
    pub project: Uuid,
    pub dataset_prefix: String,
    pub version: PendingVersion,
    pub deadline: Instant,
}

struct ParquetSink {
    out: Option<BufWriter>,
    writer: Option<AsyncArrowWriter<BufWriter>>,
    max_bytes: u64,
}

fn write_error(e: impl std::fmt::Display) -> AqsError {
    tracing::error!(error = %e, "cannot write Parquet");
    AqsError::new(ErrorCode::StorageUnavailable, "the converted file could not be saved")
}

impl ParquetSink {
    async fn abort(self) {
        if let Some(writer) = self.writer {
            let _ = writer.into_inner().abort().await;
        } else if let Some(mut out) = self.out {
            let _ = out.abort().await;
        }
    }
}

fn check_output_size(bytes: u64, max_bytes: u64) -> Result<(), AqsError> {
    if bytes > max_bytes {
        return Err(AqsError::new(
            ErrorCode::PayloadTooLarge,
            format!("the converted Parquet file exceeds the limit of {max_bytes} bytes"),
        ));
    }
    Ok(())
}

impl BatchSink for ParquetSink {
    async fn batch(&mut self, batch: RecordBatch) -> Result<(), AqsError> {
        if let Some(out) = self.out.take() {
            let props = WriterProperties::builder()
                .set_compression(Compression::ZSTD(ZstdLevel::default()))
                .set_max_row_group_row_count(Some(ROW_GROUP_ROWS))
                .build();
            self.writer = Some(AsyncArrowWriter::try_new(out, batch.schema(), Some(props)).map_err(write_error)?);
        }
        let writer = self.writer.as_mut().expect("just created");
        writer.write(&batch).await.map_err(write_error)?;
        check_output_size(writer.bytes_written() as u64, self.max_bytes)?;
        let near_limit = writer.memory_size() > 0
            && (writer.bytes_written() as u64).saturating_add(writer.memory_size() as u64) > self.max_bytes;
        if writer.memory_size() > ROW_GROUP_BYTES || near_limit {
            writer.flush().await.map_err(write_error)?;
            check_output_size(writer.bytes_written() as u64, self.max_bytes)?;
        }
        Ok(())
    }
}

pub async fn run(app: &App, job: IngestJob, slot: Slot) {
    let started = Instant::now();
    // Final object key of every new file: Parquet stays where it is, CSV is converted.
    let new: Vec<(String, bool)> = job
        .version
        .uploads
        .iter()
        .map(|u| match u.format.as_str() {
            "csv" => (format!("{}/{}.parquet", job.dataset_prefix, Uuid::new_v4()), true),
            _ => (u.object_key.clone(), false),
        })
        .collect();
    let converted: Vec<String> = new.iter().filter(|(_, c)| *c).map(|(k, _)| k.clone()).collect();
    match register(app, &job, slot, &new, &converted).await {
        Ok(done) => {
            let result =
                retry(Duration::from_secs(60), || app.db.finish_version(job.project, job.version.id, &done)).await;
            match result {
                Ok(()) => {
                    tracing::info!(version = %job.version.id, project = %job.project, files = done.files.len(), "dataset version ready");
                    app.ended(job.version.id);
                }
                Err(e) => fail(app, &job, &e.into()).await,
            }
        }
        Err(e) => fail(app, &job, &e).await,
    }
    // Nothing is left to abandon after a success.
    if !converted.is_empty()
        && let Err(e) = app.db.abandon_objects(&converted, app.cfg.retention.write_grace()).await
    {
        tracing::warn!(error = %e, version = %job.version.id, "converted files stay until their planned deletion");
    }
    app.usage(Usage {
        project: job.project,
        kind: "ingest",
        subject: job.version.id,
        compute_ms: started.elapsed().as_millis() as i64,
        bytes_scanned: job.version.uploads.iter().map(|u| u.size_bytes).sum(),
        bytes_returned: 0,
    })
    .await;
}

pub async fn fail(app: &App, job: &IngestJob, error: &AqsError) {
    tracing::info!(version = %job.version.id, project = %job.project, code = error.code.as_str(), "dataset version failed");
    if let Err(e) = retry(Duration::from_secs(60), || app.db.fail_version(job.project, job.version.id, error)).await {
        tracing::error!(version = %job.version.id, error = %e, "cannot save a failed version; the reconciler will");
    }
    app.ended(job.version.id);
}

fn lost() -> AqsError {
    AqsError::new(ErrorCode::WorkerLost, "the worker was lost")
}

async fn register(
    app: &App,
    job: &IngestJob,
    slot: Slot,
    new: &[(String, bool)],
    converted: &[String],
) -> Result<FinishedVersion, AqsError> {
    if !converted.is_empty() {
        let longest = app.cfg.execution.ingest_timeout_secs + 3600;
        app.db.plan_objects(converted, time::Duration::seconds(longest as i64)).await?;
    }
    let ttl = Duration::from_secs(app.cfg.execution.url_ttl_secs);
    let sources: Vec<String> = job.version.uploads.iter().map(|u| u.object_key.clone()).collect();
    // Kept files were checked when they were added and never change. One of them is enough to
    // compare the columns with, so appending takes equally long however many there are.
    let sample = job.version.kept.first();
    let finals: Vec<String> = new.iter().map(|(k, _)| k.clone()).chain(sample.map(|f| f.object_key.clone())).collect();
    let (source_urls, final_urls) =
        (app.objects.presign(&sources, ttl).await?, app.objects.presign(&finals, ttl).await?);

    let limits = |max_bytes| stream::Limits {
        deadline: job.deadline,
        cancel: CancellationToken::new(),
        grace: app.cfg.cancel_grace(),
        max_bytes,
    };
    // The binding is unique, so this worker is never shared or reused.
    let binding = Binding { project: job.project, fingerprint: job.version.id.as_bytes().to_vec() };
    let files = async || {
        Ok(BindFiles { datasets: vec![], extra_files: source_urls.iter().chain(&final_urls).cloned().collect() })
    };
    let acquire = app.pool.acquire(slot, binding, job.deadline, Instant::now() + ttl, files);
    let mut lease = tokio::time::timeout_at(job.deadline.into(), acquire)
        .await
        .map_err(|_| AqsError::new(ErrorCode::QueryTimedOut, "no worker became free in time"))??;

    let mut sizes: Vec<(i64, Option<String>)> =
        job.version.uploads.iter().map(|u| (u.size_bytes, u.etag.clone())).collect();
    let names = job.version.uploads.iter().map(|u| &u.filename).chain(sample.map(|f| &f.filename));
    let named: Vec<NamedFile> =
        final_urls.iter().zip(names).map(|(u, n)| NamedFile { url: u.clone(), name: n.clone() }).collect();

    // CSV has no types of its own: use those of the Parquet files it joins, or else types
    // that fit all of the new CSV files together.
    let csv: Vec<String> = new.iter().zip(&source_urls).filter(|((_, c), _)| *c).map(|(_, u)| u.clone()).collect();
    let mut columns = vec![];
    if !csv.is_empty() {
        let parquet = new.iter().map(|(_, c)| !c).chain(sample.map(|_| true));
        let msg = match parquet.zip(&named).find(|(p, _)| *p) {
            Some((_, f)) => ToEngine::InspectParquet { job_id: Uuid::new_v4(), files: vec![f.clone()] },
            None => ToEngine::SniffCsv { job_id: Uuid::new_v4(), files: csv },
        };
        let (l, result) = stream::run(lease, &msg, &limits(64 << 20), &mut NoSink).await;
        columns = result?.inspected.ok_or_else(lost)?.0;
        lease = l.ok_or_else(lost)?;
    }
    let max_output = app.cfg.uploads.max_file_bytes;
    let max_wire = max_output.saturating_mul(8);
    for (i, (key, convert)) in new.iter().enumerate() {
        if !convert {
            continue;
        }
        let name = &job.version.uploads[i].filename;
        let mut sink = ParquetSink { out: Some(app.objects.writer(key)), writer: None, max_bytes: max_output };
        let msg = ToEngine::ReadCsv { job_id: Uuid::new_v4(), file: source_urls[i].clone(), columns: columns.clone() };
        let (l, result) = stream::run(lease, &msg, &limits(max_wire), &mut sink).await;
        if let Err(e) = result {
            sink.abort().await;
            return Err(AqsError::new(e.code, format!("{name}: {}", e.message)));
        }
        lease = match l {
            Some(l) => l,
            None => {
                sink.abort().await;
                return Err(lost());
            }
        };
        let Some(mut writer) = sink.writer else {
            if let Some(mut out) = sink.out {
                let _ = out.abort().await;
            }
            return Err(AqsError::new(ErrorCode::InvalidData, format!("{name}: the file has no rows")));
        };
        if let Err(e) = writer.finish().await {
            let _ = writer.into_inner().abort().await;
            return Err(write_error(e));
        }
        let written = writer.bytes_written() as u64;
        check_output_size(written, max_output).map_err(|e| AqsError::new(e.code, format!("{name}: {}", e.message)))?;
        sizes[i] = (i64::try_from(written).unwrap_or(i64::MAX), None);
    }

    let msg = ToEngine::InspectParquet { job_id: Uuid::new_v4(), files: named };
    let (lease, result) = stream::run(lease, &msg, &limits(64 << 20), &mut NoSink).await;
    drop(lease);
    let (schema, infos) = result?.inspected.ok_or_else(lost)?;
    if infos.len() != finals.len() {
        return Err(AqsError::new(ErrorCode::WorkerLost, "the worker sent an incomplete inspection"));
    }
    if schema.iter().any(|c| c.name.contains('\0') || c.data_type.contains('\0')) {
        return Err(AqsError::new(ErrorCode::InvalidData, "column names must not contain NUL characters"));
    }
    let mut files: Vec<VersionFile> = job.version.kept.clone();
    for (i, (key, _)) in new.iter().enumerate() {
        files.push(VersionFile {
            object_key: key.clone(),
            filename: job.version.uploads[i].filename.clone(),
            size_bytes: sizes[i].0,
            etag: sizes[i].1.clone(),
            row_count: i64::try_from(infos[i].rows).unwrap_or(i64::MAX),
            row_groups: i64::try_from(infos[i].row_groups).unwrap_or(i64::MAX),
        });
    }
    Ok(FinishedVersion {
        warnings: layout_warnings(&files),
        schema,
        discard: new.iter().zip(&sources).filter(|((_, c), _)| *c).map(|(_, s)| s.clone()).collect(),
        converted: converted.to_vec(),
        files,
    })
}

/// DuckDB reads files of 100 MB to 10 GB with row groups of 100,000 to 1 million rows
/// best. Small data sets are fine as they are.
fn layout_warnings(files: &[VersionFile]) -> Vec<String> {
    let mut out = vec![];
    let total: i64 = files.iter().map(|f| f.size_bytes).sum();
    if files.len() > 10 && total / (files.len() as i64) < 100_000_000 {
        out.push(format!(
            "{} files with an average of {} KB; files of 100 MB to 10 GB are read faster",
            files.len(),
            total / files.len() as i64 / 1000
        ));
    }
    let big = files.iter().filter(|f| f.size_bytes > 10_000_000_000).count();
    if big > 0 {
        out.push(format!("{big} files are larger than 10 GB; smaller files are read faster"));
    }
    let small = files.iter().filter(|f| f.row_groups > 1 && f.row_count / f.row_groups < 100_000).count();
    if small > 0 {
        out.push(format!("{small} files have row groups below 100,000 rows; 100,000 to 1,000,000 is best"));
    }
    let large = files.iter().filter(|f| f.row_groups > 0 && f.row_count / f.row_groups > 1_000_000).count();
    if large > 0 {
        out.push(format!("{large} files have row groups above 1,000,000 rows, which limits parallel reads"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(size: i64, rows: i64, groups: i64) -> VersionFile {
        VersionFile {
            object_key: String::new(),
            filename: String::new(),
            size_bytes: size,
            etag: None,
            row_count: rows,
            row_groups: groups,
        }
    }

    #[test]
    fn layout_is_judged() {
        assert!(layout_warnings(&[file(1000, 10, 1)]).is_empty());
        assert!(layout_warnings(&[file(500_000_000, 5_000_000, 10)]).is_empty());
        assert_eq!(layout_warnings(&vec![file(1000, 10, 1); 11]).len(), 1);
        assert_eq!(layout_warnings(&[file(20_000_000_000, 10_000, 5)]).len(), 2);
        assert_eq!(layout_warnings(&[file(1_000_000, 5_000_000, 1)]).len(), 1);
    }

    #[test]
    fn output_size_limit_is_enforced() {
        assert!(check_output_size(100, 100).is_ok());
        assert_eq!(check_output_size(101, 100).unwrap_err().code, ErrorCode::PayloadTooLarge);
    }
}
