//! AES-256-GCM and random numbers. An encrypted text is nonce, tag, encrypted bytes, in this order.

use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag, aead::AeadInOut};
use zeroize::Zeroizing;

const NONCE: usize = 12;
const TAG: usize = 16;

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("the system gives no random numbers");
    bytes
}

/// `bound` is not encrypted, but the result opens only together with it.
pub fn encrypt(key: &[u8; 32], plain: &[u8], bound: &[u8]) -> Vec<u8> {
    let nonce = random::<NONCE>();
    let mut data = plain.to_vec();
    let tag = Aes256Gcm::new(key.into())
        .encrypt_inout_detached(&Nonce::from(nonce), bound, data.as_mut_slice().into())
        .expect("too long to encrypt");
    [&nonce[..], &tag[..], &data].concat()
}

/// `None`: another key, or the data was changed.
pub fn decrypt(key: &[u8; 32], data: &[u8], bound: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (nonce, rest) = data.split_first_chunk::<NONCE>()?;
    let (tag, encrypted) = rest.split_first_chunk::<TAG>()?;
    let mut plain = Zeroizing::new(encrypted.to_vec());
    Aes256Gcm::new(key.into())
        .decrypt_inout_detached(&Nonce::from(*nonce), bound, plain.as_mut_slice().into(), &Tag::from(*tag))
        .ok()?;
    Some(plain)
}

/// Bytes as base64 in JSON, as the first version (C#) wrote them.
pub mod base64_json {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'d, D: Deserializer<'d>>(d: D) -> Result<Vec<u8>, D::Error> {
        STANDARD.decode(String::deserialize(d)?).map_err(D::Error::custom)
    }
}
