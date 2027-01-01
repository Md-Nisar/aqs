//! Messages between the trusted server and the sandboxed workers.
//!
//! Every connection is a Unix stream carrying frames of
//! `[u32 length, little endian][u8 kind][payload]`. Control payloads are postcard;
//! data payloads are consecutive chunks of one Arrow IPC stream. The server treats
//! everything it reads from a worker as hostile.
//!
//! A worker process owns two connections. The *guard*, the small parent process,
//! keeps the control connection and receives kill orders. The *engine*, the child
//! that runs SQL, inherits the data connection as its standard input.

pub use aqs_core::ColumnInfo;
use aqs_core::ErrorCode;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{self, Read, Write};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

/// Bump on every incompatible change.
pub const PROTOCOL_VERSION: u32 = 1;
/// Largest control frame: a bind with the URLs of many files.
pub const MAX_FRAME: usize = 64 << 20;
/// Largest control frame the server accepts from a worker. Short items take far more memory
/// once decoded, so this bounds what a compromised worker can make the server allocate. Still large enough to describe a table of
/// 10,000 columns with long names.
pub const MAX_REPLY: usize = 1 << 20;
/// Largest data frame. Workers split their Arrow output into chunks of this size.
pub const DATA_CHUNK: usize = 1 << 20;
/// Largest body of one Arrow message, and so about the largest row. The server buffers it
/// whole before it is decoded. Workers cut batches well below this.
pub const MAX_ARROW_MESSAGE: usize = 16 << 20;

const KIND_CONTROL: u8 = 1;
const KIND_DATA: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Channel {
    Guard,
    Engine,
}

/// First frame on every connection, always sent by the guard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub version: u32,
    pub worker_id: Uuid,
    pub channel: Channel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToGuard {
    Kill,
}

/// Sent once, after the engine process has ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineExited {
    /// Killed by the kernel for exceeding the memory limit.
    pub out_of_memory: bool,
    pub signal: Option<i32>,
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetView {
    pub name: String,
    /// Presigned, read-only URLs: one per file of the pinned version.
    pub files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Param {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ToEngine {
    /// Creates the views and locks the instance. Sent exactly once.
    Bind { datasets: Vec<DatasetView>, extra_files: Vec<String> },
    /// Runs customer SQL under the SQL policy.
    Query { query_id: Uuid, attempt: i32, sql: String, params: Vec<Param> },
    /// Reads the metadata of Parquet files named in the bind.
    InspectParquet { job_id: Uuid, files: Vec<NamedFile> },
    /// Finds column types that fit all of the CSV files named in the bind.
    SniffCsv { job_id: Uuid, files: Vec<String> },
    /// Streams a CSV file named in the bind as Arrow, with these column types.
    ReadCsv { job_id: Uuid, file: String, columns: Vec<ColumnInfo> },
    /// Stops the running job with this ID and attempt.
    Interrupt { id: Uuid, attempt: i32 },
}

/// A file and what its owner calls it, for error messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedFile {
    pub url: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    pub rows: u64,
    pub row_groups: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunStats {
    pub rows: u64,
    pub engine_micros: u64,
    pub bytes_scanned: u64,
    pub spill_bytes: u64,
    /// Peak resident memory of the process, as the kernel sees it.
    pub peak_rss_bytes: u64,
    /// Memory DuckDB itself accounts for after the query.
    pub engine_memory_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FromEngine {
    Ready {
        engine_version: String,
    },
    Bound,
    BindFailed {
        code: ErrorCode,
        message: String,
    },
    /// The SQL passed the policy and touches these datasets.
    Accepted {
        datasets: Vec<String>,
    },
    Finished {
        stats: RunStats,
    },
    Failed {
        code: ErrorCode,
        message: String,
    },
    Inspected {
        columns: Vec<ColumnInfo>,
        files: Vec<FileInfo>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Frame<T> {
    Control(T),
    Data(Vec<u8>),
}

#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("connection: {0}")]
    Io(#[from] io::Error),
    #[error("frame of {0} bytes exceeds the limit")]
    TooLarge(usize),
    #[error("malformed frame")]
    Malformed,
    #[error("protocol version {0} is not supported")]
    Version(u32),
}

impl ProtocolError {
    pub fn is_eof(&self) -> bool {
        matches!(self, ProtocolError::Io(e) if e.kind() == io::ErrorKind::UnexpectedEof)
    }
}

type Res<T> = Result<T, ProtocolError>;

fn encode_control<T: Serialize>(msg: &T) -> Res<Vec<u8>> {
    let mut buf = vec![0, 0, 0, 0, KIND_CONTROL];
    buf = postcard::to_extend(msg, buf).map_err(|_| ProtocolError::Malformed)?;
    let len = buf.len() - 4;
    if len > MAX_FRAME {
        return Err(ProtocolError::TooLarge(len));
    }
    buf[..4].copy_from_slice(&(len as u32).to_le_bytes());
    Ok(buf)
}

fn data_header(len: usize) -> Res<[u8; 5]> {
    if len > DATA_CHUNK {
        return Err(ProtocolError::TooLarge(len));
    }
    let l = ((len + 1) as u32).to_le_bytes();
    Ok([l[0], l[1], l[2], l[3], KIND_DATA])
}

/// Returns the payload length and kind from a frame header.
fn parse_header(h: [u8; 5], max_control: usize) -> Res<(usize, u8)> {
    let len = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize;
    if len == 0 {
        return Err(ProtocolError::Malformed);
    }
    let limit = match h[4] {
        KIND_DATA => DATA_CHUNK + 1,
        KIND_CONTROL => max_control + 1,
        _ => return Err(ProtocolError::Malformed),
    };
    if len > limit {
        return Err(ProtocolError::TooLarge(len));
    }
    Ok((len - 1, h[4]))
}

fn decode<T: DeserializeOwned>(kind: u8, body: Vec<u8>) -> Res<Frame<T>> {
    match kind {
        KIND_CONTROL => match postcard::take_from_bytes(&body) {
            Ok((msg, [])) => Ok(Frame::Control(msg)),
            _ => Err(ProtocolError::Malformed),
        },
        KIND_DATA => Ok(Frame::Data(body)),
        _ => Err(ProtocolError::Malformed),
    }
}

pub fn write_control<T: Serialize>(w: &mut impl Write, msg: &T) -> Res<()> {
    w.write_all(&encode_control(msg)?)?;
    Ok(())
}

pub fn write_data(w: &mut impl Write, chunk: &[u8]) -> Res<()> {
    w.write_all(&data_header(chunk.len())?)?;
    w.write_all(chunk)?;
    Ok(())
}

/// For the engine, which trusts the server.
pub fn read_frame<T: DeserializeOwned>(r: &mut impl Read) -> Res<Frame<T>> {
    let mut h = [0u8; 5];
    r.read_exact(&mut h)?;
    let (len, kind) = parse_header(h, MAX_FRAME)?;
    let mut body = Vec::new();
    // Grow with the data actually received, not with the claimed length.
    if r.take(len as u64).read_to_end(&mut body)? != len {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    decode(kind, body)
}

pub async fn send_control<T: Serialize>(w: &mut (impl AsyncWrite + Unpin), msg: &T) -> Res<()> {
    w.write_all(&encode_control(msg)?).await?;
    Ok(())
}

/// For the server and the guard. Not cancel-safe: run it in a dedicated reader task.
pub async fn recv_frame<T: DeserializeOwned>(r: &mut (impl AsyncRead + Unpin)) -> Res<Frame<T>> {
    let mut h = [0u8; 5];
    r.read_exact(&mut h).await?;
    let (len, kind) = parse_header(h, MAX_REPLY)?;
    let mut body = Vec::new();
    if r.take(len as u64).read_to_end(&mut body).await? != len {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    decode(kind, body)
}

pub async fn recv_control<T: DeserializeOwned>(r: &mut (impl AsyncRead + Unpin)) -> Res<T> {
    match recv_frame(r).await? {
        Frame::Control(m) => Ok(m),
        Frame::Data(_) => Err(ProtocolError::Malformed),
    }
}

/// Reads and checks the first frame of a connection.
pub async fn recv_hello(r: &mut (impl AsyncRead + Unpin)) -> Res<Hello> {
    let hello: Hello = recv_control(r).await?;
    if hello.version != PROTOCOL_VERSION {
        return Err(ProtocolError::Version(hello.version));
    }
    Ok(hello)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn round<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(m: T) {
        let mut buf = Vec::new();
        write_control(&mut buf, &m).unwrap();
        assert_eq!(read_frame::<T>(&mut Cursor::new(buf)).unwrap(), Frame::Control(m));
    }

    #[test]
    fn every_message_round_trips() {
        let id = Uuid::now_v7();
        for channel in [Channel::Guard, Channel::Engine] {
            round(Hello { version: 1, worker_id: id, channel });
        }
        round(ToGuard::Kill);
        round(EngineExited { out_of_memory: true, signal: Some(9), exit_code: None });
        round(ToEngine::Bind {
            datasets: vec![DatasetView { name: "a".into(), files: vec!["u".into()] }],
            extra_files: vec![],
        });
        round(ToEngine::Query {
            query_id: id,
            attempt: 1,
            sql: "select ?".into(),
            params: vec![Param::Null, Param::Bool(true), Param::Int(-1), Param::Float(0.5), Param::Text("é".into())],
        });
        round(ToEngine::InspectParquet { job_id: id, files: vec![NamedFile { url: "x".into(), name: "y".into() }] });
        round(ToEngine::SniffCsv { job_id: id, files: vec!["x".into()] });
        round(ToEngine::ReadCsv { job_id: id, file: "x".into(), columns: vec![] });
        round(ToEngine::Interrupt { id, attempt: 2 });
        round(FromEngine::Ready { engine_version: "v2".into() });
        round(FromEngine::Bound);
        round(FromEngine::BindFailed { code: ErrorCode::InvalidData, message: "m".into() });
        round(FromEngine::Accepted { datasets: vec!["a".into()] });
        round(FromEngine::Finished { stats: RunStats { rows: 1, ..Default::default() } });
        round(FromEngine::Failed { code: ErrorCode::SqlError, message: "m".into() });
        round(FromEngine::Inspected {
            columns: vec![ColumnInfo { name: "a".into(), data_type: "BIGINT".into() }],
            files: vec![FileInfo { rows: 1, row_groups: 1 }],
        });
        let mut buf = Vec::new();
        write_data(&mut buf, b"abc").unwrap();
        assert_eq!(read_frame::<ToGuard>(&mut Cursor::new(buf)).unwrap(), Frame::Data(b"abc".to_vec()));
    }

    #[test]
    fn hostile_frames_are_refused() {
        let huge = [0xff, 0xff, 0xff, 0xff, KIND_DATA];
        assert!(matches!(read_frame::<ToGuard>(&mut Cursor::new(huge)), Err(ProtocolError::TooLarge(_))));
        let empty = [0, 0, 0, 0, KIND_DATA];
        assert!(matches!(read_frame::<ToGuard>(&mut Cursor::new(empty)), Err(ProtocolError::Malformed)));
        let short = [10, 0, 0, 0, KIND_DATA, 1];
        assert!(read_frame::<ToGuard>(&mut Cursor::new(short)).unwrap_err().is_eof());
        let trailing = [3, 0, 0, 0, KIND_CONTROL, 0, 0];
        assert!(matches!(read_frame::<ToGuard>(&mut Cursor::new(trailing)), Err(ProtocolError::Malformed)));
    }

    #[tokio::test]
    async fn workers_cannot_send_large_frames() {
        let too_large = async |frame: Vec<u8>| {
            matches!(recv_frame::<FromEngine>(&mut &frame[..]).await, Err(ProtocolError::TooLarge(_)))
        };
        let datasets = vec![String::new(); MAX_REPLY];
        assert!(too_large(encode_control(&FromEngine::Accepted { datasets }).unwrap()).await);
        assert!(too_large([&(DATA_CHUNK as u32 + 2).to_le_bytes()[..], &[KIND_DATA]].concat()).await);
        let unknown_kind = [1, 0, 0, 0, 99];
        assert!(matches!(recv_frame::<FromEngine>(&mut &unknown_kind[..]).await, Err(ProtocolError::Malformed)));
        let exact_control =
            [&((MAX_REPLY + 1) as u32).to_le_bytes()[..], &[KIND_CONTROL], &vec![0; MAX_REPLY]].concat();
        assert!(matches!(recv_frame::<FromEngine>(&mut &exact_control[..]).await, Err(ProtocolError::Malformed)));
        let mut largest = Vec::new();
        write_data(&mut largest, &vec![0; DATA_CHUNK]).unwrap();
        assert!(matches!(recv_frame::<FromEngine>(&mut &largest[..]).await, Ok(Frame::Data(_))));
    }

    #[tokio::test]
    async fn version_mismatch_is_refused() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        send_control(&mut a, &Hello { version: 99, worker_id: Uuid::nil(), channel: Channel::Guard }).await.unwrap();
        assert!(matches!(recv_hello(&mut b).await, Err(ProtocolError::Version(99))));
    }
}
