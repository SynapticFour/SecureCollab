#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build the npm package into wasm/pkg. The same sources give the same bytes: paths of this
# machine are left out, and compiler, lock file and wasm-bindgen are pinned.
set -euo pipefail
cd "$(dirname "$0")/.."

want=$(sed -n 's/^wasm-bindgen = "=\(.*\)"/\1/p' wasm/Cargo.toml)
have=$(wasm-bindgen --version | cut -d' ' -f2)
if [ "$want" != "$have" ]; then
  echo "wasm-bindgen $want is needed, found $have:" >&2
  echo "cargo install wasm-bindgen-cli --version $want --locked" >&2
  exit 1
fi

cargo_home=${CARGO_HOME:-$HOME/.cargo}
export RUSTFLAGS="--remap-path-prefix=$PWD=/src --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$(rustc --print sysroot)=/rust"
cargo build --locked --profile web --target wasm32-unknown-unknown -p encrypted-counting-wasm

rm -rf wasm/pkg
target=${CARGO_TARGET_DIR:-target}
wasm-bindgen --target web --remove-name-section --remove-producers-section --out-dir wasm/pkg \
  "$target/wasm32-unknown-unknown/web/encrypted_counting_wasm.wasm"
cp wasm/package.json wasm/node.js wasm/node.d.ts wasm/README.md ../LICENSE wasm/pkg/
(cd wasm/pkg && sha256sum encrypted_counting_wasm_bg.wasm encrypted_counting_wasm.js)
