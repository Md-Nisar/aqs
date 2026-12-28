//! Drives one job on a leased worker: sends it, feeds the output to a sink, and owns the
//! deadline. A user cancel, a timeout and an oversized result all stop the worker the
//! same way: interrupt, a grace period, then a kill.

use crate::pool::Lease;
use aqs_core::{AqsError, ErrorCode, redact_urls};
use aqs_protocol::{ColumnInfo, FileInfo, Frame, FromEngine, RunStats, ToEngine};
use arrow::{array::RecordBatch, buffer::Buffer, datatypes::SchemaRef, ipc::reader::StreamDecoder};
use metrics::{counter, histogram};
use std::time::{Duration, Instant};
use tokio::time::sleep_until;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub trait BatchSink: Send {
    fn batch(&mut self, batch: RecordBatch) -> impl Future<Output = Result<(), AqsError>> + Send;
}

/// For jobs that return no rows.
pub struct NoSink;
impl BatchSink for NoSink {
    async fn batch(&mut self, _: RecordBatch) -> Result<(), AqsError> {
        Ok(())
    }
}

pub struct Limits {
    pub deadline: Instant,
    pub cancel: CancellationToken,
    pub grace: Duration,
    pub max_bytes: u64,
}

#[derive(Debug, Default)]
pub struct Output {
    pub stats: RunStats,
    pub datasets: Vec<String>,
    /// Missing only for jobs without rows.
    pub schema: Option<SchemaRef>,
    pub wire_bytes: u64,
    pub inspected: Option<(Vec<ColumnInfo>, Vec<FileInfo>)>,
}

fn job_id(job: &ToEngine) -> (Uuid, i32) {
    match job {
        ToEngine::Query { query_id, attempt, .. } => (*query_id, *attempt),
        ToEngine::InspectParquet { job_id, .. }
        | ToEngine::SniffCsv { job_id, .. }
        | ToEngine::ReadCsv { job_id, .. } => (*job_id, 0),
        ToEngine::Bind { .. } | ToEngine::Interrupt { .. } => unreachable!("not a job"),
    }
}

/// Runs a job. The lease comes back only when the worker is known to be idle again;
/// otherwise it has been dropped, which kills the worker.
pub async fn run<S: BatchSink>(
    mut lease: Lease,
    job: &ToEngine,
    limits: &Limits,
    sink: &mut S,
) -> (Option<Lease>, Result<Output, AqsError>) {
    let (id, attempt) = job_id(job);
    if let Err(e) = lease.send(job).await {
        return (None, Err(e));
    }
    let deadline = limits.deadline.into();
    let mut out = Output::default();
    let mut decoder = StreamDecoder::new();
    // Set once the job has to end early, with the reason and the time of the interrupt.
    let mut stopping: Option<(AqsError, Instant)> = None;
    let timed_out = || AqsError::new(ErrorCode::QueryTimedOut, "the query reached its time limit");
    let cancelled = || AqsError::new(ErrorCode::QueryCancelled, "cancelled by request");

    loop {
        let mut stop: Option<AqsError> = None;
        let kill_at = stopping.as_ref().map_or(limits.deadline, |(_, at)| *at + limits.grace);
        tokio::select! {
            biased;
            () = limits.cancel.cancelled(), if stopping.is_none() => stop = Some(cancelled()),
            () = sleep_until(deadline), if stopping.is_none() => stop = Some(timed_out()),
            () = sleep_until(kill_at.into()), if stopping.is_some() => {
                counter!("aqs_worker_kills_total").increment(1);
                let (reason, at) = stopping.take().expect("checked");
                drop(lease);
                histogram!("aqs_interrupt_to_stop_seconds", "how" => "kill").record(at.elapsed().as_secs_f64());
                return (None, Err(reason));
            }
            frame = lease.recv() => match frame {
                Err(e) => {
                    let e = stopping.map_or(e, |(reason, _)| reason);
                    return (None, Err(e));
                }
                // Keep reading while stopping, or the worker would block on its socket
                // and never notice the interrupt.
                Ok(Frame::Data(_)) if stopping.is_some() => {}
                Ok(Frame::Data(bytes)) => {
                    out.wire_bytes += bytes.len() as u64;
                    if out.wire_bytes > limits.max_bytes {
                        stop = Some(AqsError::new(
                            ErrorCode::ResultTooLarge,
                            format!("the result is larger than the limit of {} bytes", limits.max_bytes),
                        ));
                    } else {
                        let mut buf = Buffer::from_vec(bytes);
                        while stop.is_none() && !buf.is_empty() {
                            match decoder.decode(&mut buf) {
                                Ok(Some(batch)) => {
                                    let r = tokio::select! {
                                        biased;
                                        () = limits.cancel.cancelled() => Err(cancelled()),
                                        () = sleep_until(deadline) => Err(timed_out()),
                                        r = sink.batch(batch) => r,
                                    };
                                    stop = r.err();
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    tracing::error!(worker = %lease.worker_id(), error = %e, "malformed Arrow data");
                                    return (None, Err(AqsError::new(ErrorCode::WorkerLost, "the worker sent malformed data")));
                                }
                            }
                        }
                    }
                }
                Ok(Frame::Control(msg)) => match msg {
                    FromEngine::Accepted { datasets } => out.datasets = datasets,
                    FromEngine::Finished { stats } => {
                        if let Some((reason, at)) = stopping {
                            histogram!("aqs_interrupt_to_stop_seconds", "how" => "interrupt").record(at.elapsed().as_secs_f64());
                            return (Some(lease), Err(reason));
                        }
                        out.stats = stats;
                        out.schema = decoder.schema();
                        if out.schema.is_none() || decoder.finish().is_err() {
                            return (None, Err(AqsError::new(ErrorCode::WorkerLost, "the worker sent an incomplete result")));
                        }
                        return (Some(lease), Ok(out));
                    }
                    FromEngine::Inspected { columns, files } => {
                        out.inspected = Some((columns, files));
                        return (Some(lease), Ok(out));
                    }
                    FromEngine::Failed { code, message } => {
                        let e = match stopping {
                            Some((reason, at)) => {
                                histogram!("aqs_interrupt_to_stop_seconds", "how" => "interrupt").record(at.elapsed().as_secs_f64());
                                reason
                            }
                            None => AqsError::new(code, redact_urls(&message)),
                        };
                        return (Some(lease), Err(e));
                    }
                    FromEngine::Ready { .. } | FromEngine::Bound | FromEngine::BindFailed { .. } => {
                        return (None, Err(AqsError::new(ErrorCode::WorkerLost, "the worker broke the protocol")));
                    }
                },
            },
        }
        if let Some(reason) = stop {
            stopping = Some((reason, Instant::now()));
            if let Err(e) = lease.send(&ToEngine::Interrupt { id, attempt }).await {
                return (None, Err(stopping.map_or(e, |(reason, _)| reason)));
            }
        }
    }
}
