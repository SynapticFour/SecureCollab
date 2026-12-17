// SPDX-License-Identifier: Apache-2.0
//! Write a whole round with invented members, for other implementations to check against.
//!
//!     cargo run --example vectors > vectors/round.json
//!
//! The file in the repository is fixed. A new one is only needed for a new version of the format.

#[path = "../tests/common/mod.rs"]
mod common;

use common::World;
use encrypted_counting::{Board, Tally};
use serde_json::json;

fn main() {
    let mut w = World::new();
    let mut uploads = w.uploads.clone();
    // One that does not count: signed by somebody who is not a member.
    uploads.push(
        encrypted_counting::make_upload(
            &w.round,
            &encrypted_counting::SigningKey::generate(&mut rand::rngs::OsRng),
            "small",
            &[1, 0],
            &mut rand::rngs::OsRng,
        )
        .unwrap(),
    );
    let closing = common::close(&w.organiser, &w.round, &w.firms, &uploads);
    let tally = Tally::new(&w.round, &closing, &uploads).unwrap();
    let confirms = w.confirm_all(&tally);
    let help = [0, 1].map(|i| w.contribute(i, &tally, &confirms, None).unwrap());
    let mut messages = vec![w.plan.clone()];
    messages.extend(w.board.clone());
    messages.push(closing);
    messages.extend(uploads);
    messages.extend(confirms);
    messages.extend(help);

    let mut changed = messages[0].clone();
    changed.body.0[10] ^= 1;
    let mut renamed = messages[0].clone();
    renamed.kind = "counting/1/card".into();
    let outcome = Board::new(messages.clone(), None).unwrap().outcome().unwrap();
    let file = json!({
        "about": "A round with invented members. See ../PROTOCOL.md.",
        "ids": messages.iter().map(|m| m.id()).collect::<Vec<_>>(),
        "messages": messages,
        "outcome": outcome,
        "bad_signatures": [changed, renamed],
    });
    println!("{}", serde_json::to_string_pretty(&file).unwrap());
}
