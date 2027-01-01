//! Drives one job on a leased worker: sends it, feeds the output to a sink, and owns the
//! deadline. A user cancel, a timeout and an oversized result all stop the worker the
//! same way: interrupt, a grace period, then a kill.

use crate::pool::Lease;
use aqs_core::{AqsError, ErrorCode, redact_urls};
use aqs_protocol::{ColumnInfo, FileInfo, Frame, FromEngine, MAX_ARROW_MESSAGE, RunStats, ToEngine};
use arrow::{
    array::RecordBatch,
    buffer::Buffer,
    datatypes::SchemaRef,
    ipc::{reader::StreamDecoder, root_as_message},
};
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

const MAX_HEADER: usize = 16 << 20;

/// Reads the framing of an Arrow stream ahead of the decoder. The decoder would inflate
/// compressed buffers to any size; workers never send them, so they are refused.
#[derive(Debug)]
enum Framing {
    Prefix(Vec<u8>),
    Header { want: usize, bytes: Vec<u8> },
    Body { left: usize },
}

impl Framing {
    fn malformed(what: &str) -> AqsError {
        tracing::error!(what, "malformed Arrow data from a worker");
        AqsError::new(ErrorCode::WorkerLost, "the worker sent malformed data")
    }

    fn check(&mut self, mut data: &[u8]) -> Result<(), AqsError> {
        let mut take = |n: usize| {
            let (head, rest) = data.split_at(n.min(data.len()));
            data = rest;
            head
        };
        loop {
            match self {
                Framing::Prefix(p) => {
                    let got = take(8 - p.len());
                    p.extend_from_slice(got);
                    if p.len() < 8 {
                        return Ok(());
                    }
                    let want = u32::from_le_bytes([p[4], p[5], p[6], p[7]]) as usize;
                    if p[..4] != [0xff; 4] || want > MAX_HEADER {
                        return Err(Self::malformed("message prefix"));
                    }
                    *self = if want == 0 { Framing::Prefix(vec![]) } else { Framing::Header { want, bytes: vec![] } };
                }
                Framing::Header { want, bytes } => {
                    let got = take(*want - bytes.len());
                    bytes.extend_from_slice(got);
                    if bytes.len() < *want {
                        return Ok(());
                    }
                    let m = root_as_message(bytes).map_err(|_| Self::malformed("message header"))?;
                    let batch = m.header_as_record_batch().or_else(|| m.header_as_dictionary_batch()?.data());
                    if batch.is_some_and(|b| b.compression().is_some()) {
                        return Err(Self::malformed("compressed batch"));
                    }
                    let left = usize::try_from(m.bodyLength()).map_err(|_| Self::malformed("body length"))?;
                    if left > MAX_ARROW_MESSAGE {
                        return Err(AqsError::new(
                            ErrorCode::ResultTooLarge,
                            "the values are too large: one row may have at most 16 MB",
                        ));
                    }
                    *self = if left == 0 { Framing::Prefix(vec![]) } else { Framing::Body { left } };
                }
                Framing::Body { left } => {
                    *left -= take(*left).len();
                    if *left > 0 {
                        return Ok(());
                    }
                    *self = Framing::Prefix(vec![]);
                }
            }
        }
    }
}

/// Statistics are stored and summed up, so a worker must not be able to send any number. Its time
/// is measured here, because quotas count it.
fn plausible(s: RunStats, elapsed: Duration) -> RunStats {
    const MAX: u64 = 1 << 50;
    RunStats {
        rows: s.rows.min(MAX),
        engine_micros: u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX).min(MAX),
        bytes_scanned: s.bytes_scanned.min(MAX),
        spill_bytes: s.spill_bytes.min(MAX),
        peak_rss_bytes: s.peak_rss_bytes.min(MAX),
        engine_memory_bytes: s.engine_memory_bytes.min(MAX),
    }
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
    let inspects = matches!(job, ToEngine::InspectParquet { .. } | ToEngine::SniffCsv { .. });
    let started = Instant::now();
    // Time that the results took to save. The worker does not compute meanwhile.
    let mut saving = Duration::ZERO;
    let deadline = limits.deadline.into();
    let mut out = Output::default();
    let mut decoder = StreamDecoder::new();
    let mut framing = Framing::Prefix(vec![]);
    // Set once the job has to end early, with the reason and the time of the interrupt.
    let mut stopping: Option<(AqsError, Instant)> = None;
    let timed_out = || AqsError::new(ErrorCode::QueryTimedOut, "the query reached its time limit");
    let cancelled = || AqsError::new(ErrorCode::QueryCancelled, "cancelled by request");
    // A worker that does not read must not hold up a cancel or the deadline.
    let sent = tokio::select! {
        biased;
        () = limits.cancel.cancelled() => Err(cancelled()),
        () = sleep_until(deadline) => Err(timed_out()),
        r = lease.send(job) => r,
    };
    if let Err(e) = sent {
        return (None, Err(e));
    }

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
                    } else if let Err(e) = framing.check(&bytes) {
                        return (None, Err(e));
                    } else {
                        let mut buf = Buffer::from_vec(bytes);
                        while stop.is_none() && !buf.is_empty() {
                            match decoder.decode(&mut buf) {
                                Ok(Some(batch)) => {
                                    let before = Instant::now();
                                    let r = tokio::select! {
                                        biased;
                                        () = limits.cancel.cancelled() => Err(cancelled()),
                                        () = sleep_until(deadline) => Err(timed_out()),
                                        r = sink.batch(batch) => r,
                                    };
                                    saving += before.elapsed();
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
                    FromEngine::Finished { stats } if !inspects => {
                        if let Some((reason, at)) = stopping {
                            histogram!("aqs_interrupt_to_stop_seconds", "how" => "interrupt").record(at.elapsed().as_secs_f64());
                            return (Some(lease), Err(reason));
                        }
                        out.stats = plausible(stats, started.elapsed().saturating_sub(saving));
                        out.schema = decoder.schema();
                        if out.schema.is_none() || decoder.finish().is_err() {
                            return (None, Err(AqsError::new(ErrorCode::WorkerLost, "the worker sent an incomplete result")));
                        }
                        return (Some(lease), Ok(out));
                    }
                    FromEngine::Inspected { columns, files } if inspects => {
                        if let Some((reason, _)) = stopping {
                            return (Some(lease), Err(reason));
                        }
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
                        // After an internal error DuckDB refuses everything else.
                        let reusable = code != ErrorCode::Internal;
                        return (reusable.then_some(lease), Err(e));
                    }
                    _ => {
                        return (None, Err(AqsError::new(ErrorCode::WorkerLost, "the worker broke the protocol")));
                    }
                },
            },
        }
        if let Some(reason) = stop {
            stopping = Some((reason, Instant::now()));
            let interrupt = tokio::time::timeout(limits.grace, lease.send(&ToEngine::Interrupt { id, attempt })).await;
            if !matches!(interrupt, Ok(Ok(())))
                && let Some((reason, _)) = stopping
            {
                return (None, Err(reason));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arrow::{
        array::{ArrayRef, Int64Array, ListArray, StringArray},
        datatypes::Int32Type,
        ipc::writer::StreamWriter,
    };
    use std::sync::Arc;

    /// Whatever a worker sends, reading it ends in batches or an error.
    #[test]
    fn damaged_streams_are_errors() {
        let columns: [(&str, ArrayRef); 3] = [
            ("i", Arc::new(Int64Array::from(vec![Some(1), None, Some(3)]))),
            ("s", Arc::new(StringArray::from(vec![Some("a"), None, Some("some longer text")]))),
            (
                "l",
                Arc::new(ListArray::from_iter_primitive::<Int32Type, _, _>([
                    Some(vec![Some(1), None]),
                    None,
                    Some(vec![]),
                ])),
            ),
        ];
        let batch = RecordBatch::try_from_iter(columns).unwrap();
        let mut w = StreamWriter::try_new(vec![], &batch.schema()).unwrap();
        w.write(&batch).unwrap();
        w.write(&batch).unwrap();
        let good = w.into_inner().unwrap();

        let read = |data: &[u8], chunk: usize| -> Result<usize, ()> {
            let (mut framing, mut decoder, mut rows) = (Framing::Prefix(vec![]), StreamDecoder::new(), 0);
            for part in data.chunks(chunk) {
                framing.check(part).map_err(drop)?;
                let mut buf = Buffer::from_vec(part.to_vec());
                while !buf.is_empty() {
                    if let Some(b) = decoder.decode(&mut buf).map_err(drop)? {
                        // What the sinks do with it.
                        crate::json::rows(std::slice::from_ref(&b), 1 << 20).map_err(drop)?;
                        rows += b.num_rows();
                    }
                }
            }
            Ok(rows)
        };
        for chunk in [1, 7, 100, 1 << 20] {
            assert_eq!(read(&good, chunk), Ok(6));
        }

        let mut seed: u64 = std::env::var("FUZZ_SEED").map_or(1, |s| s.parse().unwrap());
        let seconds: u64 = std::env::var("FUZZ_SECONDS").map_or(0, |s| s.parse().unwrap());
        println!("FUZZ_SEED={seed}");
        let mut next = |n: usize| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        let (started, mut cases, mut errors) = (Instant::now(), 0, 0);
        while cases < 20_000 || started.elapsed().as_secs() < seconds {
            cases += 1;
            let mut data = good.clone();
            for _ in 0..=next(3) {
                let at = next(data.len());
                match next(4) {
                    0 => data[at] ^= 1 << next(8),
                    1 => data[at] = [0, 1, 0x7f, 0x80, 0xff][next(5)],
                    2 => data.truncate(at.max(1)),
                    _ => drop(data.drain(at..(at + next(16)).min(data.len()))),
                }
                if data.is_empty() {
                    data.push(0);
                }
            }
            let chunk = 1 + next(data.len());
            let result = std::panic::catch_unwind(|| read(&data, chunk));
            errors += usize::from(
                result.unwrap_or_else(|_| panic!("case {cases} panicked, chunk {chunk}: {data:?}")).is_err(),
            );
        }
        assert!(errors > cases / 10, "{errors} errors in {cases} cases");
    }
}
