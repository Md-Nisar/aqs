//! Answers that hold a place until they are sent. A client that reads too slowly loses the
//! rest, because otherwise a few of them could keep every place for days.

use crate::app::{Pass, lock_unpoisoned};
use axum::body::{Body, Bytes};
use futures_util::stream;
use metrics::counter;
use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;

/// Copied out piece by piece, so that what the connection still holds is small.
const CHUNK: usize = 64 << 10;

struct Rest {
    data: Vec<u8>,
    sent: usize,
    _pass: Option<Pass>,
}

/// The client has `grace`, and a second more for every `rate` bytes it has taken.
pub fn body(data: Vec<u8>, pass: Option<Pass>, grace: Duration, rate: u64) -> Body {
    let rest = Arc::new(Mutex::new(Some(Rest { data, sent: 0, _pass: pass })));
    let gone = CancellationToken::new();
    tokio::spawn(watch(rest.clone(), gone.clone(), grace, rate.max(1)));
    // The guard goes away with the stream: at its end, or when the client has left.
    let chunks = stream::try_unfold((rest, gone.drop_guard(), false), |(rest, guard, last)| async move {
        if last {
            return Ok(None);
        }
        let (chunk, last) = {
            let mut place = lock_unpoisoned(&rest);
            let r = place.as_mut().ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "the client is too slow"))?;
            let end = r.data.len().min(r.sent + CHUNK);
            let chunk = Bytes::copy_from_slice(&r.data[r.sent..end]);
            r.sent = end;
            let last = end == r.data.len();
            if last {
                *place = None;
            }
            (chunk, last)
        };
        Ok::<_, io::Error>(Some((chunk, (rest, guard, last))))
    });
    Body::from_stream(chunks)
}

async fn watch(rest: Arc<Mutex<Option<Rest>>>, gone: CancellationToken, grace: Duration, rate: u64) {
    let started = Instant::now();
    loop {
        let due = {
            let mut place = lock_unpoisoned(&rest);
            let Some(r) = place.as_ref() else { return };
            let due = started + grace + Duration::from_secs(r.sent as u64 / rate);
            if due <= Instant::now() {
                *place = None;
                counter!("aqs_slow_downloads_total").increment(1);
                return;
            }
            due
        };
        tokio::select! {
            () = gone.cancelled() => return,
            () = sleep_until(due) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    #[tokio::test(start_paused = true)]
    async fn slow_clients_lose_the_rest_and_others_get_everything() {
        let data: Vec<u8> = (0..1_000_000u32).map(|i| i as u8).collect();
        let (grace, rate) = (Duration::from_secs(10), 64 << 10);

        // One chunk a second is exactly fast enough.
        let mut s = body(data.clone(), None, grace, rate).into_data_stream();
        let mut got = vec![];
        while let Some(chunk) = s.next().await {
            got.extend_from_slice(&chunk.unwrap());
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(got == data);

        let mut s = body(data, None, grace, rate).into_data_stream();
        assert_eq!(s.next().await.unwrap().unwrap().len(), CHUNK);
        tokio::time::sleep(Duration::from_secs(12)).await;
        assert!(s.next().await.unwrap().is_err());

        let mut empty = body(vec![], None, grace, rate).into_data_stream();
        assert!(empty.next().await.is_none_or(|c| c.unwrap().is_empty()));
    }
}
