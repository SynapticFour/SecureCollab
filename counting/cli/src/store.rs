// SPDX-License-Identifier: Apache-2.0
//! One encrypted file per person: Argon2id for the passphrase, XChaCha20-Poly1305 for the
//! content. Writing replaces the file as a whole, so a crash leaves the old or the new one.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use encrypted_counting::message::Bytes;
use rand_core::{OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::Res;

const HEADER: &[u8] = b"counting store 1";
const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;

#[derive(Serialize, Deserialize)]
struct Sealed {
    format: u32,
    salt: Bytes,
    nonce: Bytes,
    content: Bytes,
}

pub struct Store {
    file: PathBuf,
    passphrase: Zeroizing<String>,
}

impl Store {
    pub fn new(file: PathBuf, passphrase: Zeroizing<String>) -> Self {
        Self { file, passphrase }
    }

    fn cipher(&self, salt: &[u8]) -> Res<XChaCha20Poly1305> {
        let params = Params::new(MEMORY_KIB, PASSES, 1, Some(32)).map_err(|e| e.to_string())?;
        let mut key = Zeroizing::new([0; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(self.passphrase.as_bytes(), salt, &mut *key)
            .map_err(|e| e.to_string())?;
        Ok(XChaCha20Poly1305::new(key.as_slice().into()))
    }

    pub fn load<T: DeserializeOwned>(&self) -> Res<T> {
        let text = fs::read(&self.file)
            .map_err(|e| format!("{}: {e}. Run init first.", self.file.display()))?;
        let sealed: Sealed = serde_json::from_slice(&text)?;
        if sealed.format != 1 || sealed.nonce.0.len() != 24 {
            return Err("the file was written by another version".into());
        }
        let payload = Payload { msg: &sealed.content.0, aad: HEADER };
        let content = self
            .cipher(&sealed.salt.0)?
            .decrypt(XNonce::from_slice(&sealed.nonce.0), payload)
            .map_err(|_| "wrong passphrase, or the file is damaged")?;
        Ok(serde_json::from_slice(&Zeroizing::new(content))?)
    }

    pub fn save<T: Serialize>(&self, value: &T) -> Res<()> {
        let mut salt = [0; 16];
        let mut nonce = [0; 24];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        let plain = Zeroizing::new(serde_json::to_vec(value)?);
        let payload = Payload { msg: &plain, aad: HEADER };
        let content = self
            .cipher(&salt)?
            .encrypt(XNonce::from_slice(&nonce), payload)
            .map_err(|_| "cannot encrypt")?;
        let sealed = Sealed {
            format: 1,
            salt: Bytes(salt.into()),
            nonce: Bytes(nonce.into()),
            content: Bytes(content),
        };
        write_whole(&self.file, &serde_json::to_vec(&sealed)?, true)
    }
}

/// Write next to the target and rename.
pub fn write_whole(file: &Path, content: &[u8], private: bool) -> Res<()> {
    if let Some(folder) = file.parent() {
        fs::create_dir_all(folder)?;
    }
    let part = file.with_extension(format!("part{}", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut out = options.open(&part)?;
    out.write_all(content)?;
    out.sync_all()?;
    fs::rename(&part, file)?;
    Ok(())
}
