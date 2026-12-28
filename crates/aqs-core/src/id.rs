use time::OffsetDateTime;
use uuid::Uuid;

/// Time-ordered ID. `queries` is partitioned by month, and the creation time comes
/// from the ID itself, so a lookup by ID only touches one partition.
pub fn new_id() -> Uuid {
    Uuid::now_v7()
}

/// Millisecond creation time embedded in a version 7 UUID; `None` for any other kind.
pub fn created_at(id: Uuid) -> Option<OffsetDateTime> {
    if id.get_version_num() != 7 {
        return None;
    }
    let ms = (id.as_u128() >> 80) as i128;
    OffsetDateTime::from_unix_timestamp_nanos(ms * 1_000_000).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_round_trips() {
        let at = created_at(new_id()).unwrap();
        assert!((OffsetDateTime::now_utc() - at).abs() < time::Duration::seconds(5));
        assert!(created_at(Uuid::new_v4()).is_none());
    }
}
