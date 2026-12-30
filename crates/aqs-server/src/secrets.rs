//! API keys, encryption of SQL text, request fingerprints and signed cursors.

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use aqs_core::{AqsError, ErrorCode};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

/// A new API key. The token is shown once; only the digest is stored.
pub struct NewKey {
    pub token: String,
    pub prefix: String,
    pub digest: Vec<u8>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `aqs_<12 hex digits>_<256 random bits>`. A fast digest is enough: the secret is
/// random, so there is nothing to guess offline.
pub fn new_key() -> NewKey {
    let prefix = hex(&rand::random::<[u8; 6]>());
    let token = format!("aqs_{prefix}_{}", URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>()));
    NewKey { digest: digest(&token), prefix, token }
}

pub fn digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// The lookup prefix of a well-formed token.
pub fn key_prefix(token: &str) -> Option<&str> {
    let (prefix, secret) = token.strip_prefix("aqs_")?.split_once('_')?;
    (prefix.len() == 12 && secret.len() == 43).then_some(prefix)
}

pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cursor {
    pub query: Uuid,
    pub segment: u32,
    pub row: u64,
}

/// Keys derived from the master key, one per purpose.
#[derive(Clone)]
pub struct Secrets {
    sql: Aes256Gcm,
    cursor: [u8; 32],
    fingerprint: [u8; 32],
}

fn mac(key: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length works");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

const FORMAT: u8 = 1;
const TAG: usize = 16;

impl Secrets {
    pub fn new(master_hex: &str) -> anyhow::Result<Self> {
        anyhow::ensure!(
            master_hex.len() == 64 && master_hex.bytes().all(|b| b.is_ascii_hexdigit()),
            "AQS_SECRETS__MASTER_KEY must be 64 hex digits; try `openssl rand -hex 32`"
        );
        let bytes: Vec<u8> =
            (0..32).map(|i| u8::from_str_radix(&master_hex[2 * i..2 * i + 2], 16)).collect::<Result<_, _>>()?;
        let master: [u8; 32] = bytes.try_into().expect("validated 64 hex digits");
        let derive = |label: &str| -> [u8; 32] { mac(&master, label.as_bytes()).try_into().expect("32 bytes") };
        Ok(Self {
            sql: Aes256Gcm::new_from_slice(&derive("aqs sql v1"))?,
            cursor: derive("aqs cursor v1"),
            fingerprint: derive("aqs fingerprint v1"),
        })
    }

    /// The ciphertext is tied to the query ID, so rows cannot be swapped.
    pub fn encrypt(&self, query: Uuid, plain: &[u8]) -> Vec<u8> {
        let nonce: [u8; 12] = rand::random();
        let payload = Payload { msg: plain, aad: query.as_bytes() };
        let sealed = self.sql.encrypt(&Nonce::from(nonce), payload).expect("within AES-GCM limits");
        [&[FORMAT][..], &nonce, &sealed].concat()
    }

    pub fn decrypt(&self, query: Uuid, data: &[u8]) -> Option<Vec<u8>> {
        let (FORMAT, rest) = (*data.first()?, data.get(1..)?) else { return None };
        let nonce: [u8; 12] = rest.get(..12)?.try_into().ok()?;
        self.sql.decrypt(&Nonce::from(nonce), Payload { msg: &rest[12..], aad: query.as_bytes() }).ok()
    }

    /// Keyed, so a fingerprint kept after the text is purged cannot be used to test guesses.
    pub fn fingerprint(&self, data: &[u8]) -> Vec<u8> {
        mac(&self.fingerprint, data)
    }

    pub fn seal_cursor(&self, c: &Cursor) -> String {
        let mut body = postcard::to_stdvec(c).expect("plain data");
        let tag = mac(&self.cursor, &body);
        body.extend_from_slice(&tag[..TAG]);
        URL_SAFE_NO_PAD.encode(body)
    }

    pub fn open_cursor(&self, query: Uuid, text: &str) -> Result<Cursor, AqsError> {
        let open = || {
            let raw = URL_SAFE_NO_PAD.decode(text).ok()?;
            let (body, tag) = raw.split_at_checked(raw.len().checked_sub(TAG)?)?;
            if !same(&mac(&self.cursor, body)[..TAG], tag) {
                return None;
            }
            let (c, rest) = postcard::take_from_bytes::<Cursor>(body).ok()?;
            (rest.is_empty() && c.query == query).then_some(c)
        };
        open().ok_or_else(|| AqsError::new(ErrorCode::InvalidRequest, "the cursor is not valid for this query"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets() -> Secrets {
        Secrets::new(&"ab".repeat(32)).unwrap()
    }

    #[test]
    fn keys_parse_back() {
        let k = new_key();
        assert_eq!(key_prefix(&k.token), Some(k.prefix.as_str()));
        assert!(same(&digest(&k.token), &k.digest));
        for bad in ["", "aqs_", "aqs_x_y", &k.token[1..], &k.token[..40]] {
            assert_eq!(key_prefix(bad), None, "{bad}");
        }
        assert!(Secrets::new("abc").is_err() && Secrets::new(&"zz".repeat(32)).is_err());
        assert!(Secrets::new(&format!("{}z", "ab".repeat(32))).is_err());
        assert!(Secrets::new(&format!("{}a", "ab".repeat(32))).is_err());
    }

    #[test]
    fn sql_is_bound_to_its_query() {
        let (s, a, b) = (secrets(), Uuid::now_v7(), Uuid::now_v7());
        let c = s.encrypt(a, b"select 1");
        assert_eq!(s.decrypt(a, &c).unwrap(), b"select 1");
        assert!(s.decrypt(b, &c).is_none() && s.decrypt(a, &c[..5]).is_none() && s.decrypt(a, &[]).is_none());
    }

    #[test]
    fn forged_cursors_are_refused() {
        let (s, q) = (secrets(), Uuid::now_v7());
        let text = s.seal_cursor(&Cursor { query: q, segment: 2, row: 7 });
        assert_eq!(s.open_cursor(q, &text).unwrap().row, 7);
        assert!(s.open_cursor(Uuid::now_v7(), &text).is_err());
        for i in 0..text.len() {
            let mut t = text.clone().into_bytes();
            t[i] = if t[i] == b'A' { b'B' } else { b'A' };
            assert!(s.open_cursor(q, std::str::from_utf8(&t).unwrap()).is_err(), "byte {i}");
        }
        assert!(s.open_cursor(q, "").is_err());
        let mut body = postcard::to_stdvec(&Cursor { query: q, segment: 2, row: 7 }).unwrap();
        body.push(0);
        let tag = mac(&s.cursor, &body);
        body.extend_from_slice(&tag[..TAG]);
        assert!(s.open_cursor(q, &URL_SAFE_NO_PAD.encode(body)).is_err());
    }

    /// Digests are stored, so a change would lock every key out.
    #[test]
    fn key_digests_are_sha256() {
        assert_eq!(hex(&digest("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let k = new_key();
        assert_eq!((k.digest.as_slice(), key_prefix(&k.token)), (digest(&k.token).as_slice(), Some(k.prefix.as_str())));
        assert!(same(&k.digest, &digest(&k.token)) && !same(&k.digest, &digest("aqs_other")));
    }

    #[test]
    fn fingerprints_need_the_key() {
        let (s, other) = (secrets(), Secrets::new(&"cd".repeat(32)).unwrap());
        assert_eq!(s.fingerprint(b"SELECT 1"), s.fingerprint(b"SELECT 1"));
        assert_ne!(s.fingerprint(b"SELECT 1"), s.fingerprint(b"SELECT 2"));
        assert_ne!(s.fingerprint(b"SELECT 1"), other.fingerprint(b"SELECT 1"));
        assert_ne!(s.fingerprint(b"SELECT 1"), digest("SELECT 1"));
    }
}
