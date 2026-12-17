// SPDX-License-Identifier: Apache-2.0
//! Creating the key with a key holder or a server that does not play fair.

mod common;

use common::*;
use encrypted_counting::*;
use rand::rngs::OsRng;

struct Start {
    identities: Vec<Identity>,
    plan: Message,
}

fn start() -> Start {
    let identities: Vec<_> = ["a", "b", "c"].map(|n| Identity::new(n, &mut OsRng)).into();
    let plan = Message::sign(&SigningKey::generate(&mut OsRng), &make_plan(&identities));
    Start { identities, plan }
}

fn kind(messages: &[Message], kind: &str) -> Vec<Message> {
    messages.iter().filter(|m| m.kind == format!("counting/1/{kind}")).cloned().collect()
}

#[test]
fn state_survives_being_written_and_read_at_every_step() {
    let s = start();
    let mut holders = make_holders(&s.plan, &s.identities);
    for _ in 0..4 {
        let board: Vec<_> = holders.iter().flat_map(|h| h.sent().to_vec()).collect();
        for (holder, identity) in holders.iter_mut().zip(&s.identities) {
            holder.advance(identity, &board, &mut OsRng).unwrap();
            *holder = serde_json::from_str(&serde_json::to_string(holder).unwrap()).unwrap();
        }
    }
    let board: Vec<_> = holders.iter().flat_map(|h| h.sent().to_vec()).collect();
    Round::open(&s.plan, &ready(&board)).unwrap();
    assert!(holders.iter().all(HolderRound::has_part));
}

#[test]
fn nobody_shows_its_part_before_all_have_committed() {
    let s = start();
    let mut holders = make_holders(&s.plan, &s.identities);
    let two: Vec<_> = holders[..2].iter().flat_map(|h| h.sent().to_vec()).collect();
    assert!(!holders[0].advance(&s.identities[0], &two, &mut OsRng).unwrap());
    assert_eq!(holders[0].sent().len(), 1);
}

/// The server shows key holder 0 another commit of key holder 2 than it shows to 1.
#[test]
fn two_faces_of_one_key_holder_are_noticed() {
    let s = start();
    let mut honest = make_holders(&s.plan, &s.identities);
    let twin = HolderRound::join(&s.identities[2], &s.plan, &mut OsRng).unwrap();
    let commits: Vec<_> = honest.iter().flat_map(|h| h.sent().to_vec()).collect();

    // Both at once: contradiction.
    let both = [commits.clone(), twin.sent().to_vec()].concat();
    let seen = honest[0].advance(&s.identities[0], &both, &mut OsRng);
    assert_eq!(code(seen), Code::Contradiction);

    // One each: noticed at the next step, before a secret share is sent.
    let other = [&commits[..2], twin.sent()].concat();
    honest[0].advance(&s.identities[0], &other, &mut OsRng).unwrap();
    honest[1].advance(&s.identities[1], &commits, &mut OsRng).unwrap();
    let reveals = [&commits[..], honest[0].sent()].concat();
    assert_eq!(code(honest[1].advance(&s.identities[1], &reveals, &mut OsRng)), Code::Proof);
    assert!(kind(honest[1].sent(), "deal").is_empty());
}

#[test]
fn a_damaged_secret_share_is_attributed_and_can_be_repeated() {
    let s = start();
    let mut holders = make_holders(&s.plan, &s.identities);
    for _ in 0..2 {
        let board: Vec<_> = holders.iter().flat_map(|h| h.sent().to_vec()).collect();
        for (h, i) in holders.iter_mut().zip(&s.identities) {
            h.advance(i, &board, &mut OsRng).unwrap();
        }
    }
    let board: Vec<_> = holders.iter().flat_map(|h| h.sent().to_vec()).collect();
    // Key holder 1 sends a share that cannot be read.
    let secret = serde_json::to_value(&s.identities[1]).unwrap();
    let key: [u8; 32] = serde_json::from_value(secret["signing"].clone()).unwrap();
    let broken: Vec<_> = board
        .iter()
        .map(|m| {
            let mut m = m.clone();
            if m.kind.ends_with("deal") && m.key == s.identities[1].card().key {
                let text = String::from_utf8(m.body.0.clone()).unwrap();
                let at = text.find("sealed\":\"").unwrap() + 60;
                m.body.0[at] = if m.body.0[at] == b'A' { b'B' } else { b'A' };
                let mut bytes =
                    format!("{} {} {} ", m.kind.len(), m.kind, m.body.0.len()).into_bytes();
                bytes.extend(&m.body.0);
                use ed25519_dalek::Signer;
                m.signature.0 = SigningKey::from_bytes(&key).sign(&bytes).to_vec();
            }
            m
        })
        .collect();
    let error = holders[0].advance(&s.identities[0], &broken, &mut OsRng).unwrap_err();
    assert!(error.detail.contains("key holder 2 (b)"), "{error}");
    // The state is unchanged: with the right message it goes on.
    assert!(holders[0].advance(&s.identities[0], &board, &mut OsRng).unwrap());
    assert!(holders[0].has_part());
}

#[test]
fn a_round_needs_all_three_confirmations_of_the_same_keys() {
    let w = World::new();
    let all = ready(&w.board);
    assert_eq!(code(Round::open(&w.plan, &all[..2])), Code::Missing);
    let twice = [all[0].clone(), all[0].clone(), all[1].clone()];
    assert_eq!(code(Round::open(&w.plan, &twice)), Code::Missing);
    let other = World::new();
    assert_eq!(code(Round::open(&other.plan, &all)), Code::WrongRound);
}

#[test]
fn a_plan_with_other_keys_under_my_name_is_refused() {
    let s = start();
    let imposter = Identity::new("a", &mut OsRng);
    let joined = HolderRound::join(&imposter, &s.plan, &mut OsRng);
    assert_eq!(code(joined), Code::WrongSigner);
}

#[test]
fn messages_of_strangers_do_not_disturb() {
    let s = start();
    let mut holders = make_holders(&s.plan, &s.identities);
    let stranger = Identity::new("a", &mut OsRng);
    let mut plan = make_plan(&s.identities);
    plan.key_holders[0] = stranger.card().open().unwrap();
    let foreign = Message::sign(&SigningKey::generate(&mut OsRng), &plan);
    let noise = HolderRound::join(&stranger, &foreign, &mut OsRng).unwrap().sent().to_vec();
    let board: Vec<_> = holders.iter().flat_map(|h| h.sent().to_vec()).chain(noise).collect();
    assert!(holders[0].advance(&s.identities[0], &board, &mut OsRng).unwrap());
}
