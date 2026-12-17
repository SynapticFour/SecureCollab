// SPDX-License-Identifier: Apache-2.0
//! RUSTSEC-2026-0620: with a nightly compiler, curve25519-dalek 4.1 picks an AVX-512 backend that
//! can give wrong results. Remove this with curve25519-dalek 5.1.

use std::{env, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let x86 = env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|arch| arch == "x86_64");
    let backend = env::var("CARGO_CFG_CURVE25519_DALEK_BACKEND").unwrap_or_default();
    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let version = Command::new(rustc).arg("--version").output().expect("rustc must run");
    let version = String::from_utf8_lossy(&version.stdout).into_owned();
    let nightly = version.contains("nightly") || version.contains("-dev");
    if x86 && nightly && !["serial", "fiat"].contains(&backend.as_str()) {
        panic!(
            "Use a stable compiler, or RUSTFLAGS='--cfg curve25519_dalek_backend=\"serial\"': \
             with nightly, curve25519-dalek 4.1 can compute wrong results (RUSTSEC-2026-0620)."
        );
    }
}
