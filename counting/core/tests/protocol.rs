// SPDX-License-Identifier: Apache-2.0
//! Each test is one promise of PROTOCOL.md, or one attack on it.

mod common;

use common::*;
use encrypted_counting::{
    count::{Contribution, Kind},
    *,
};
use rand::rngs::OsRng;

const SMALL: [&[usize]; 2] = [&[3], &[2, 2, 2]];

/// Change the JSON of a body and sign it again with `key`: a cheating but valid sender.
fn forge(message: &Message, key: &SigningKey, change: impl Fn(&mut serde_json::Value)) -> Message {
    struct Raw(serde_json::Value);
    impl serde::Serialize for Raw {
        fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
            self.0.serialize(s)
        }
    }
    impl<'de> serde::Deserialize<'de> for Raw {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            serde_json::Value::deserialize(d).map(Raw)
        }
    }
    impl message::Body for Raw {
        const TYPE: &'static str = "counting/1/upload";
    }
    let mut value = serde_json::from_slice(&message.body.0).unwrap();
    change(&mut value);
    Message::sign(key, &Raw(value))
}

fn rejected(tally: &Tally) -> Vec<&str> {
    tally.rejected.iter().map(|r| r.reason.as_str()).collect()
}

#[test]
fn any_two_key_holders_give_the_exact_counts() {
    for pair in [[0, 1], [1, 2], [2, 0]] {
        let mut w = World::new();
        let tally = w.tally();
        let confirms = w.confirm_all(&tally);
        let help = pair.map(|i| w.contribute(i, &tally, &confirms, None).unwrap());
        let counts = tally.open(&w.round, &help).unwrap();
        assert_eq!(counts[0].counts.as_ref().unwrap(), &SMALL);
        // Four large firms are named, but not opened.
        assert_eq!((counts[1].size, &counts[1].counts), (4, &None));
    }
}

#[test]
fn a_missing_key_holder_must_be_named_by_a_person() {
    let mut w = World::new();
    let tally = w.tally();
    let confirms = [0, 1].map(|i| w.confirm(i, &tally));
    assert_eq!(code(w.contribute(0, &tally, &confirms, None)), Code::Missing);
    let help = [0, 1].map(|i| w.contribute(i, &tally, &confirms, Some(2)).unwrap());
    tally.open(&w.round, &help).unwrap();
}

#[test]
fn one_key_holder_cannot_open_anything() {
    let mut w = World::new();
    let tally = w.tally();
    let confirms = w.confirm_all(&tally);
    let own = std::slice::from_ref(&confirms[0]);
    for without in [None, Some(1), Some(2)] {
        assert_eq!(code(w.contribute(0, &tally, own, without)), Code::Missing);
    }
    let one = w.contribute(0, &tally, &confirms, None).unwrap();
    assert_eq!(code(tally.open(&w.round, std::slice::from_ref(&one))), Code::Missing);
    assert_eq!(code(tally.open(&w.round, &[one.clone(), one])), Code::Contradiction);
}

#[test]
fn a_key_holder_helps_once_and_then_has_no_part() {
    let mut w = World::new();
    let tally = w.tally();
    let confirms = w.confirm_all(&tally);
    assert!(serde_json::to_string(&w.holders[0]).unwrap().contains("secret_share"));
    w.contribute(0, &tally, &confirms, None).unwrap();
    assert!(w.holders[0].is_closed());
    assert_eq!(code(w.contribute(0, &tally, &confirms, None)), Code::Closed);
    assert!(!serde_json::to_string(&w.holders[0]).unwrap().contains("secret_share"));
}

/// Key holder 2, the organiser and the server work together. They want two lists opened that
/// differ by one firm: the difference would be its answers. 2 confirms to each of the two others
/// what it wants to hear.
#[test]
fn one_dishonest_key_holder_cannot_have_two_lists_opened() {
    let mut w = World::new();
    let uploads = w.uploads.clone();
    let [full, short] = [w.tally_of(&uploads), w.tally_of(&uploads[1..])];
    let mut twin: HolderRound =
        serde_json::from_str(&serde_json::to_string(&w.holders[2]).unwrap()).unwrap();
    let to_0 = w.confirm(2, &full);
    let to_1 = twin.confirm(&w.identities[2], &w.round, &short, &[], 0).unwrap();

    let confirm_0 = w.confirm(0, &full);
    let confirm_1 = w.confirm(1, &short);
    assert_eq!(
        code(w.contribute(0, &full, &[confirm_0.clone(), to_0.clone()], None)),
        Code::Missing
    );
    assert_eq!(
        code(w.contribute(1, &short, &[confirm_1.clone(), to_1.clone()], None)),
        Code::Missing
    );

    // An honest one does not change its mind, whatever it is shown later.
    assert_eq!(code(w.try_confirm(0, &short, &[], 0)), Code::Contradiction);
    assert_eq!(code(w.contribute(0, &short, &[confirm_1.clone(), to_1], None)), Code::Missing);

    // "Key holder 1 is missing" is refused if its other confirmation is there.
    let all = [confirm_0, confirm_1, to_0];
    assert_eq!(code(w.contribute(0, &full, &all, Some(1))), Code::Contradiction);
    assert!(w.holders[0].has_part() && w.holders[1].has_part());
}

#[test]
fn help_for_one_list_does_not_open_another() {
    let mut w = World::new();
    let uploads = w.uploads.clone();
    let [full, short] = [w.tally_of(&uploads), w.tally_of(&uploads[1..])];
    let confirms = w.confirm_all(&full);
    let help = [0, 1].map(|i| w.contribute(i, &full, &confirms, None).unwrap());
    assert_eq!(code(short.open(&w.round, &help)), Code::WrongRound);
}

#[test]
fn groups_that_are_too_small_are_not_even_confirmed() {
    let mut w = World::new();
    let uploads = w.uploads[2..].to_vec(); // four small and four large firms are left
    let tally = w.tally_of(&uploads);
    assert_eq!(code(w.try_confirm(0, &tally, &[], 0)), Code::TooFew);
    assert!(w.holders[0].has_part(), "a refusal must not cost the key part");
    let full = w.tally();
    w.confirm(0, &full);
}

#[test]
fn bad_uploads_are_left_out_and_named_but_do_not_stop_the_round() {
    let w = World::new();
    let stranger = SigningKey::generate(&mut OsRng);
    let mut uploads = w.uploads.clone();
    uploads.push(make_upload(&w.round, &stranger, "small", &[1, 0], &mut OsRng).unwrap());
    let tally = w.tally_of(&uploads);
    assert_eq!((tally.accepted.len(), rejected(&tally)), (10, vec!["not_a_member"]));

    // Two uploads of one member: neither counts, because nobody can say which is meant.
    let mut uploads = w.uploads.clone();
    uploads.push(make_upload(&w.round, &w.firms[0].key, "small", &[0, 0], &mut OsRng).unwrap());
    let tally = w.tally_of(&uploads);
    assert_eq!((tally.accepted.len(), rejected(&tally)), (9, vec!["duplicate"; 2]));

    // Rubbish with the key of a member does not knock it out.
    let mut uploads = w.uploads.clone();
    let mut rubbish = uploads[0].clone();
    rubbish.signature.0[5] ^= 1;
    rubbish.body.0.push(b' ');
    uploads.push(rubbish);
    let tally = w.tally_of(&uploads);
    assert_eq!((tally.accepted.len(), rejected(&tally)), (10, vec!["signature"]));
}

/// The server cannot add or drop anything after the organiser has closed the round.
#[test]
fn only_what_the_organiser_has_named_counts() {
    let w = World::new();
    assert_eq!(code(Tally::new(&w.round, &w.closing, &w.uploads[1..])), Code::Missing);
    let late = make_upload(&w.round, &w.firms[0].key, "small", &[0, 0], &mut OsRng).unwrap();
    let more = [w.uploads.clone(), w.uploads.clone(), vec![late]].concat();
    assert_eq!(Tally::new(&w.round, &w.closing, &more).unwrap().list(), w.tally().list());
}

#[test]
fn the_wrong_group_is_refused() {
    let w = World::new();
    let mut uploads = w.uploads.clone();
    uploads[0] = make_upload(&w.round, &w.firms[0].key, "large", &[1, 0], &mut OsRng).unwrap();
    assert_eq!(rejected(&w.tally_of(&uploads)), ["not_a_member"]);
}

/// A member that works with the server wants to read firm 0. In each case the original is
/// missing, so that comparing uploads with each other would not help.
#[test]
fn answers_of_somebody_else_are_worthless() {
    let w = World::new();
    let thief = &w.firms[5].key;
    let other = serde_json::from_slice::<serde_json::Value>(&w.uploads[1].body.0).unwrap();
    let value = |c: elastic_elgamal::Ciphertext<_>| serde_json::to_value(c).unwrap();
    let stolen: elastic_elgamal::Ciphertext<elastic_elgamal::group::Ristretto> = {
        let body: serde_json::Value = serde_json::from_slice(&w.uploads[0].body.0).unwrap();
        serde_json::from_value(body["answers"][0]["slots"][0]["value"].clone()).unwrap()
    };
    let fresh = w.round.keys.shared_key().encrypt(0_u64, &mut OsRng);
    let attacks = [
        ("copy", forge(&w.uploads[0], thief, |_| {})),
        (
            "copy of one value",
            forge(&w.uploads[5], thief, |v| {
                v["answers"][0] = other["answers"][0].clone();
            }),
        ),
        (
            "scaled",
            forge(&w.uploads[5], thief, |v| {
                v["answers"][0]["slots"][0]["value"] = value(stolen * 1000_u64);
            }),
        ),
        (
            "disguised",
            forge(&w.uploads[0], thief, |v| {
                v["answers"][0]["slots"][0]["value"] = value(stolen + fresh);
            }),
        ),
        (
            "moved to another question",
            forge(&w.uploads[5], thief, |v| {
                let slots = v["answers"][1]["slots"].as_array_mut().unwrap();
                slots.swap(0, 1);
            }),
        ),
        (
            "no sum proof",
            forge(&w.uploads[5], thief, |v| {
                v["answers"][1].as_object_mut().unwrap().remove("sum");
            }),
        ),
        (
            "foreign sum proof",
            forge(&w.uploads[5], thief, |v| {
                v["answers"][1]["sum"] = other["answers"][1]["sum"].clone();
            }),
        ),
    ];
    for (name, attack) in attacks {
        let mut uploads = w.uploads[1..5].to_vec();
        uploads.push(attack);
        let tally = w.tally_of(&uploads);
        assert_eq!(tally.accepted.len(), 4, "{name}");
        assert!(["proof", "malformed"].contains(&rejected(&tally)[0]), "{name}");
    }
}

/// Choosing two options, or none, must not pass.
#[test]
fn one_of_several_means_exactly_one() {
    let w = World::new();
    let key = &w.firms[0].key;
    let a = make_upload(&w.round, key, "small", &[1, 0], &mut OsRng).unwrap();
    let b = make_upload(&w.round, key, "small", &[1, 1], &mut OsRng).unwrap();
    let b: serde_json::Value = serde_json::from_slice(&b.body.0).unwrap();
    // Slot 1 of b is a valid 1 with a valid proof for this very place.
    let both =
        forge(&a, key, |v| v["answers"][1]["slots"][1] = b["answers"][1]["slots"][1].clone());
    let none =
        forge(&a, key, |v| v["answers"][1]["slots"][0] = b["answers"][1]["slots"][0].clone());
    for upload in [both, none] {
        let body: Upload = upload.open().unwrap();
        assert_eq!(code(body.check(&w.round, upload.key)), Code::Proof);
    }
}

#[test]
fn an_upload_is_valid_in_its_round_only() {
    let w = World::new();
    let other = World::new();
    let body: Upload = w.uploads[0].open().unwrap();
    assert_eq!(code(body.check(&other.round, w.uploads[0].key)), Code::WrongRound);
    assert!(make_upload(&w.round, &w.firms[0].key, "small", &[2, 0], &mut OsRng).is_err());
    assert!(make_upload(&w.round, &w.firms[0].key, "small", &[1], &mut OsRng).is_err());
}

#[test]
fn equal_answers_look_different() {
    let w = World::new();
    let make = || make_upload(&w.round, &w.firms[0].key, "small", &[1, 1], &mut OsRng).unwrap();
    assert_ne!(make().body, make().body);
}

#[test]
fn only_the_organiser_closes_the_round() {
    let w = World::new();
    let forged = close(&w.firms[0].key, &w.round, &w.firms, &w.uploads);
    assert_eq!(code(Tally::new(&w.round, &forged, &w.uploads)), Code::WrongSigner);
}

#[test]
fn a_wrong_contribution_is_noticed_and_attributed() {
    let mut w = World::new();
    let tally = w.tally();
    let confirms = w.confirm_all(&tally);
    let mut help = [0, 1].map(|i| w.contribute(i, &tally, &confirms, None).unwrap());
    let mut body: Contribution = help[1].open().unwrap();
    body.groups[0].shares.swap(0, 1);
    // The test may sign as the second key holder: its identity can be written and read.
    let secret: serde_json::Value = serde_json::to_value(&w.identities[1]).unwrap();
    let key: [u8; 32] = serde_json::from_value(secret["signing"].clone()).unwrap();
    help[1] = Message::sign(&SigningKey::from_bytes(&key), &body);
    let error = tally.open(&w.round, &help).unwrap_err();
    assert_eq!(error.code, Code::Proof);
    assert!(error.detail.contains("key holder 2"), "{error}");
}

#[test]
fn published_shares_have_no_exact_extremes() {
    let p = |kind, percent| Published { kind, percent };
    assert_eq!((publish(0, 5), publish(1, 5)), (p(Kind::AtMost, 20), p(Kind::AtMost, 20)));
    assert_eq!((publish(4, 5), publish(5, 5)), (p(Kind::AtLeast, 80), p(Kind::AtLeast, 80)));
    assert_eq!((publish(3, 7), publish(2, 9)), (p(Kind::About, 40), p(Kind::About, 20)));
}

#[test]
fn a_plan_that_could_mislead_is_refused() {
    let w = World::new();
    let good = make_plan(&w.identities);
    type Change = (&'static str, fn(&mut Plan));
    let changes: [Change; 9] = [
        ("group of four", |p| p.min_group = 4),
        ("two key holders", |p| drop(p.key_holders.pop())),
        ("one key holder twice", |p| p.key_holders[1] = p.key_holders[0].clone()),
        ("question twice", |p| p.questions[1] = p.questions[0].clone()),
        ("one option", |p| p.questions[1].options.truncate(1)),
        ("no question", |p| p.questions.clear()),
        ("terminal control", |p| p.title = "\u{1b}[2J".into()),
        ("reversed text", |p| p.title = "a\u{202e}b".into()),
        ("group twice", |p| p.groups[1] = p.groups[0].clone()),
    ];
    for (name, change) in changes {
        let mut plan = good.clone();
        change(&mut plan);
        assert_eq!(code(plan.check()), Code::Malformed, "{name}");
    }
    good.check().unwrap();
}
