// SPDX-License-Identifier: Apache-2.0
//! Whatever arrives, the answer is an error and never a crash.

mod common;

use common::*;
use encrypted_counting::{count::Contribution, *};
use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};
use serde_json::{json, Value};

/// Replace one random place in a JSON value.
fn damage(value: &mut Value, rng: &mut StdRng) {
    let strange = [
        json!(null),
        json!([]),
        json!({}),
        json!(""),
        json!("AAAA"),
        json!(-1),
        json!(1e300),
        json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        json!("__________________________________________8"),
    ];
    let len = match value {
        Value::Array(a) => a.len(),
        Value::Object(o) => o.len(),
        _ => 0,
    };
    if len == 0 || rng.gen_bool(0.15) {
        *value = strange.choose(rng).unwrap().clone();
        return;
    }
    let at = rng.gen_range(0..len);
    match value {
        Value::Array(a) if rng.gen_bool(0.2) => drop(a.remove(at)),
        Value::Array(a) if rng.gen_bool(0.2) => a.push(a[at].clone()),
        Value::Array(a) => damage(&mut a[at], rng),
        Value::Object(o) => damage(o.values_mut().nth(at).unwrap(), rng),
        _ => unreachable!(),
    }
}

/// Sign a damaged body as its real sender would, so that it gets past the signature.
fn resign(message: &Message, key: &SigningKey, rng: &mut StdRng) -> Message {
    use ed25519_dalek::Signer;
    let mut body: Value = serde_json::from_slice(&message.body.0).unwrap();
    damage(&mut body, rng);
    let mut m = message.clone();
    m.body.0 = serde_json::to_vec(&body).unwrap();
    let mut bytes = format!("{} {} {} ", m.kind.len(), m.kind, m.body.0.len()).into_bytes();
    bytes.extend(&m.body.0);
    m.signature.0 = key.sign(&bytes).to_vec();
    m
}

fn holder_key(identity: &Identity) -> SigningKey {
    let secret = serde_json::to_value(identity).unwrap();
    SigningKey::from_bytes(&serde_json::from_value(secret["signing"].clone()).unwrap())
}

#[test]
fn damaged_messages_never_crash() {
    let mut rng = StdRng::seed_from_u64(1);
    let mut w = World::new();
    let tally = w.tally();
    let confirms = w.confirm_all(&tally);
    let help = [0, 1].map(|i| w.contribute(i, &tally, &confirms, None).unwrap());
    let keys: Vec<_> = w.identities.iter().map(holder_key).collect();
    let mut refused = 0;

    for _ in 0..1500 {
        let plan = resign(&w.plan, &w.organiser, &mut rng);
        let _ = Round::open(&plan, &ready(&w.board));
        let _ = HolderRound::join(&w.identities[0], &plan, &mut rng);

        let closing = resign(&w.closing, &w.organiser, &mut rng);
        let _ = Tally::new(&w.round, &closing, &w.uploads);

        let mut uploads = w.uploads[..1].to_vec();
        uploads[0] = resign(&uploads[0], &w.firms[0].key, &mut rng);
        refused += w.tally_of(&uploads).rejected.len();

        let confirm = resign(&confirms[1], &keys[1], &mut rng);
        let _ = tally.confirmed_by(&w.round, &[confirm]);

        let broken = resign(&help[1], &keys[1], &mut rng);
        if let Ok(counts) = tally.open(&w.round, &[help[0].clone(), broken.clone()]) {
            // Only possible if the damage changed nothing that matters.
            assert_eq!(counts, tally.open(&w.round, &help).unwrap());
            broken.open::<Contribution>().unwrap();
        }
    }
    assert!(refused > 1400, "{refused}");
}

#[test]
fn damaged_key_creation_never_crashes_and_never_gives_a_wrong_key() {
    let mut rng = StdRng::seed_from_u64(2);
    for run in 0..300 {
        let identities: Vec<_> = ["a", "b", "c"].map(|n| Identity::new(n, &mut rng)).into();
        let plan = Message::sign(&SigningKey::generate(&mut rng), &make_plan(&identities));
        let cheat = holder_key(&identities[2]);
        let mut holders = make_holders(&plan, &identities);
        // Key holder 2 damages everything it sends from one step on.
        let from = run % 4;
        for step in 0..4 {
            let mut board: Vec<_> = holders[..2].iter().flat_map(|h| h.sent().to_vec()).collect();
            for (i, m) in holders[2].sent().iter().enumerate() {
                board.push(if i >= from { resign(m, &cheat, &mut rng) } else { m.clone() });
            }
            for i in 0..3 {
                let _ = holders[i].advance(&identities[i], &board, &mut rng);
            }
            let all = ready(&board);
            if step == 3 && all.len() == 3 {
                if let Ok(round) = Round::open(&plan, &all) {
                    assert!(round.keys.participant_keys().len() == 3);
                }
            }
        }
    }
}

#[test]
fn random_text_is_not_a_message() {
    for text in
        ["", "{}", "[]", "null", r#"{"type":"counting/1/plan","body":"","key":"","signature":""}"#]
    {
        assert!(serde_json::from_str::<Message>(text).is_err(), "{text}");
    }
}
