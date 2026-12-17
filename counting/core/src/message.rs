// SPDX-License-Identifier: Apache-2.0
//! Signed messages. `PROTOCOL.md` describes the format for other implementations.
//!
//! The signature covers the exact bytes of the body, so nobody has to agree on how JSON is
//! written. Type and lengths are part of the signed bytes, so that a message cannot be taken
//! for one of another type.

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::error::{fail, Code, Error, Result};

/// Largest body. A plan with many members is the largest message there is.
pub const MAX_BODY: usize = 8 * 1024 * 1024;

/// 32 bytes, written as base64url: a hash or a public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Id(pub [u8; 32]);

impl std::fmt::Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&Base64UrlUnpadded::encode_string(&self.0))
    }
}

impl Id {
    /// Short form that two people can compare on the phone.
    pub fn fingerprint(&self) -> String {
        let hash = Sha256::digest(self.0);
        let blocks: Vec<_> =
            hash[..10].chunks(2).map(|c| format!("{:02x}{:02x}", c[0], c[1])).collect();
        blocks.join(" ")
    }

    pub fn parse(text: &str) -> Result<Self> {
        let bytes = Base64UrlUnpadded::decode_vec(text).ok().and_then(|b| b.try_into().ok());
        bytes.map(Self).ok_or(Error { code: Code::Malformed, detail: "not 32 bytes".into() })
    }
}

impl Serialize for Id {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// Bytes of any length, written as base64url.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bytes(pub Vec<u8>);

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&Base64UrlUnpadded::encode_string(&self.0))
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Base64UrlUnpadded::decode_vec(&text).map(Self).map_err(serde::de::Error::custom)
    }
}

/// The content of a message.
pub trait Body: Serialize + DeserializeOwned {
    const TYPE: &'static str;
}

/// A signed message as it travels and is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    #[serde(rename = "type")]
    pub kind: String,
    pub body: Bytes,
    pub key: Id,
    pub signature: Bytes,
}

fn signed_bytes(kind: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!("{} {kind} {} ", kind.len(), body.len()).into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

impl Message {
    pub fn sign<B: Body>(key: &SigningKey, body: &B) -> Self {
        let body = serde_json::to_vec(body).expect("a body is always valid JSON");
        let signature = key.sign(&signed_bytes(B::TYPE, &body)).to_vec();
        Self {
            kind: B::TYPE.into(),
            body: Bytes(body),
            key: Id(key.verifying_key().to_bytes()),
            signature: Bytes(signature),
        }
    }

    /// Check type and signature and read the body.
    pub fn open<B: Body>(&self) -> Result<B> {
        if self.kind != B::TYPE {
            return fail(Code::Malformed, format!("expected {}, not {}", B::TYPE, self.kind));
        }
        if self.body.0.len() > MAX_BODY {
            return fail(Code::Malformed, "the body is too long");
        }
        let valid = VerifyingKey::from_bytes(&self.key.0).is_ok_and(|key| {
            Signature::from_slice(&self.signature.0).is_ok_and(|s| {
                key.verify_strict(&signed_bytes(&self.kind, &self.body.0), &s).is_ok()
            })
        });
        if !valid {
            return fail(Code::Signature, format!("{}: the signature does not match", self.kind));
        }
        serde_json::from_slice(&self.body.0)
            .map_err(|e| Error { code: Code::Malformed, detail: format!("{}: {e}", self.kind) })
    }

    /// Name of this message: the hash of its signed bytes and its key.
    pub fn id(&self) -> Id {
        let hash = Sha256::new()
            .chain_update(signed_bytes(&self.kind, &self.body.0))
            .chain_update(self.key.0);
        Id(hash.finalize().into())
    }
}
