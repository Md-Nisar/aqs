//! The engine process: reads orders from standard input (a socket inherited from the
//! guard), runs one job at a time and streams Arrow back.

use crate::{
    WorkerConfig,
    engine::{Engine, Prepared, RunError, Sink},
    sandbox,
};
use anyhow::{Context, bail};
use aqs_core::{AqsError, ErrorCode, redact_urls};
use aqs_protocol::{
    DATA_CHUNK, Frame, FromEngine, MAX_ARROW_MESSAGE, RunStats, ToEngine, read_frame, write_control, write_data,
};
use arrow::{datatypes::SchemaRef, ipc::writer::StreamWriter, record_batch::RecordBatch};
use std::{
    io::{self, Write},
    os::{fd::AsFd, unix::net::UnixStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};
use uuid::Uuid;

/// A single interrupt sent before execution starts is lost, so it is repeated until
/// the query returns. One job runs at a time, so it can never hit the wrong one.
const INTERRUPT_EVERY: Duration = Duration::from_millis(50);

/// Cuts an Arrow IPC stream into data frames.
struct FrameWriter<'a> {
    out: &'a mut UnixStream,
    buf: Vec<u8>,
}

impl FrameWriter<'_> {
    fn send(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            write_data(self.out, &self.buf).map_err(io::Error::other)?;
            self.buf.clear();
        }
        Ok(())
    }
}

impl Write for FrameWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = data.len().min(DATA_CHUNK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        if self.buf.len() == DATA_CHUNK {
            self.send()?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct SocketSink<'a> {
    out: Option<FrameWriter<'a>>,
    writer: Option<StreamWriter<FrameWriter<'a>>>,
}

/// Cuts a batch until each part has at most `max` bytes or is a single row. DuckDB counts
/// 2,048 rows to a batch, however large they are, and the server holds a message in memory.
fn split(batch: &RecordBatch, max: usize, parts: &mut Vec<RecordBatch>) {
    let rows = batch.num_rows();
    let bytes: usize =
        batch.columns().iter().map(|c| c.to_data().get_slice_memory_size().unwrap_or(usize::MAX / 1024)).sum();
    if rows < 2 || bytes <= max {
        parts.push(batch.clone());
    } else {
        split(&batch.slice(0, rows / 2), max, parts);
        split(&batch.slice(rows / 2, rows - rows / 2), max, parts);
    }
}

impl Sink for SocketSink<'_> {
    fn schema(&mut self, schema: SchemaRef) -> anyhow::Result<()> {
        let out = self.out.take().context("schema sent twice")?;
        self.writer = Some(StreamWriter::try_new(out, &schema)?);
        Ok(())
    }
    fn batch(&mut self, batch: &RecordBatch) -> anyhow::Result<()> {
        let writer = self.writer.as_mut().context("batch before schema")?;
        let mut parts = vec![];
        split(batch, MAX_ARROW_MESSAGE / 2, &mut parts);
        parts.iter().try_for_each(|b| writer.write(b))?;
        Ok(())
    }
}

#[derive(Default)]
struct Progress {
    /// Job accepted most recently, with its sequence number.
    current: Mutex<Option<(Uuid, i32, u64)>>,
    /// Highest finished sequence number. Locked while an interrupt is sent, so that a late
    /// one cannot hit the next job.
    completed: Mutex<u64>,
    /// Highest sequence number that has been cancelled.
    cancelled: AtomicU64,
}

pub fn run(cfg: WorkerConfig) -> anyhow::Result<()> {
    // If memory runs out, the kernel has to pick this process and not the guard. The guard
    // cannot set this: it is too late as soon as the process has confined itself.
    std::fs::write("/proc/self/oom_score_adj", "1000").context("cannot offer the engine to the OOM killer")?;
    if let Err(e) = sandbox::confine(&cfg) {
        if cfg.require_sandbox || cfg.require_landlock {
            return Err(e.context("cannot confine the engine process"));
        }
        eprintln!("running without the process sandbox: {e:#}");
    }

    let mut socket = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    let mut reader = socket.try_clone()?;
    let prepared = Prepared::open(&cfg)?;
    write_control(&mut socket, &FromEngine::Ready { engine_version: prepared.version()? })?;

    let Frame::Control(ToEngine::Bind { datasets, extra_files }) = read_frame(&mut reader)? else {
        bail!("expected a bind");
    };
    let engine = match prepared.bind(&datasets, &extra_files) {
        Ok(e) => e,
        Err(e) => {
            write_control(&mut socket, &FromEngine::BindFailed { code: e.code, message: redact_urls(&e.message) })?;
            return Ok(());
        }
    };
    write_control(&mut socket, &FromEngine::Bound)?;

    let progress = Arc::new(Progress::default());
    let handle = engine.interrupt_handle();
    let (tx, rx) = mpsc::channel::<(u64, ToEngine)>();
    let state = progress.clone();
    thread::Builder::new().name("engine".into()).spawn(move || {
        for (seq, job) in rx {
            if let Err(e) = execute(&engine, &mut socket, &state, seq, job) {
                eprintln!("connection to the server lost: {e:#}");
                std::process::exit(1);
            }
        }
    })?;

    let mut seq = 0;
    loop {
        let msg = match read_frame::<ToEngine>(&mut reader) {
            Ok(Frame::Control(m)) => m,
            Ok(Frame::Data(_)) => bail!("unexpected data frame"),
            Err(e) if e.is_eof() => std::process::exit(0),
            Err(e) => return Err(e.into()),
        };
        let (id, attempt) = match &msg {
            ToEngine::Query { query_id, attempt, .. } => (*query_id, *attempt),
            ToEngine::InspectParquet { job_id, .. }
            | ToEngine::SniffCsv { job_id, .. }
            | ToEngine::ReadCsv { job_id, .. } => (*job_id, 0),
            ToEngine::Bind { .. } => bail!("already bound"),
            ToEngine::Interrupt { id, attempt } => {
                let current = *progress.current.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some((cid, cattempt, seq)) = current
                    && (cid, cattempt) == (*id, *attempt)
                    && progress.cancelled.fetch_max(seq, Ordering::SeqCst) < seq
                {
                    let (progress, handle) = (progress.clone(), handle.clone());
                    thread::spawn(move || {
                        loop {
                            {
                                let completed =
                                    progress.completed.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                                if *completed >= seq {
                                    return;
                                }
                                handle.interrupt();
                            }
                            thread::sleep(INTERRUPT_EVERY);
                        }
                    });
                }
                continue;
            }
        };
        seq += 1;
        *progress.current.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((id, attempt, seq));
        tx.send((seq, msg)).context("engine thread ended")?;
    }
}

fn execute(engine: &Engine, socket: &mut UnixStream, p: &Progress, seq: u64, job: ToEngine) -> anyhow::Result<()> {
    let result = run_job(engine, socket, p, seq, job);
    // From here on no interrupt may be sent: the next job must not see it.
    *p.completed.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = seq;
    let reply = match result {
        Ok(reply) => reply,
        // Any message can quote the query, so it is cut to fit in a frame.
        Err(RunError::Job(e)) => FromEngine::Failed { code: e.code, message: redact_urls(&e.message) },
        Err(RunError::Sink(e)) => return Err(e),
    };
    write_control(socket, &reply)?;
    Ok(())
}

fn run_job(
    engine: &Engine,
    socket: &mut UnixStream,
    p: &Progress,
    seq: u64,
    job: ToEngine,
) -> Result<FromEngine, RunError> {
    match job {
        ToEngine::Query { sql, params, .. } => {
            let datasets = engine.check(&sql)?;
            write_control(&mut *socket, &FromEngine::Accepted { datasets: datasets.into_iter().collect() })
                .map_err(|e| RunError::Sink(e.into()))?;
            if p.cancelled.load(Ordering::SeqCst) >= seq {
                return Err(AqsError::new(ErrorCode::QueryCancelled, "cancelled before it started").into());
            }
            stream(socket, |sink| engine.run_unchecked(&sql, &params, sink))
        }
        ToEngine::ReadCsv { file, columns, .. } => stream(socket, |sink| engine.read_csv(&file, &columns, sink)),
        ToEngine::SniffCsv { files, .. } => {
            Ok(FromEngine::Inspected { columns: engine.sniff_csv(&files)?, files: vec![] })
        }
        ToEngine::InspectParquet { files, .. } => {
            let (columns, files) = engine.inspect_parquet(&files)?;
            Ok(FromEngine::Inspected { columns, files })
        }
        ToEngine::Bind { .. } | ToEngine::Interrupt { .. } => unreachable!("handled by the reader"),
    }
}

fn stream(
    socket: &mut UnixStream,
    run: impl FnOnce(&mut dyn Sink) -> Result<RunStats, RunError>,
) -> Result<FromEngine, RunError> {
    let out = FrameWriter { out: socket, buf: Vec::with_capacity(DATA_CHUNK) };
    let mut sink = SocketSink { out: Some(out), writer: None };
    let stats = run(&mut sink)?;
    let finish = || -> anyhow::Result<()> {
        let mut out = sink.writer.context("no schema")?.into_inner()?;
        Ok(out.send()?)
    };
    finish().map_err(RunError::Sink)?;
    Ok(FromEngine::Finished { stats })
}
