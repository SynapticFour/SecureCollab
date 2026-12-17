// SPDX-License-Identifier: Apache-2.0
//! Each test is one promise of the README, or one attack on it.

use std::collections::HashMap;

use peer_benchmark::*;

const ANSWERS: [[bool; 4]; 6] = [
    [true, false, true, true],
    [true, false, false, true],
    [true, false, true, true],
    [true, false, false, false],
    [true, false, true, false],
    [true, false, false, false],
];

struct Setting {
    people: Vec<Participant>,
    members: Members,
    holders: Vec<KeyHolder>,
    server: Server,
}

/// Six small firms and four large ones; four are too few.
fn setting() -> Setting {
    let small = (0..6).map(|i| Participant::new(&format!("S{i}"), "small"));
    let people: Vec<_> = small
        .chain((0..4).map(|i| Participant::new(&format!("L{i}"), "large")))
        .collect();
    let members: Members = people
        .iter()
        .map(|p| (p.name.clone(), (p.group.clone(), p.identity())))
        .collect::<HashMap<_, _>>();
    let questions = ["a", "b", "c", "d"].map(String::from).to_vec();
    let (round, holders) =
        create_round("2026-Q4", questions, 5, ["x", "y", "z"], &members).unwrap();
    let mut server = Server::new(round.clone(), members.clone());
    server.uploads = people
        .iter()
        .zip(ANSWERS.iter().cycle())
        .map(|(p, a)| p.upload(&round, a))
        .collect();
    Setting {
        people,
        members,
        holders,
        server,
    }
}

/// The holder must refuse, and with the expected reason, not by accident.
fn assert_refused(s: &mut Setting, uploads: &[Upload], reason: &str) {
    let round = s.server.round.clone();
    let Refused(why) = s.holders[0]
        .help_decrypt(&round, uploads)
        .expect_err("must be refused");
    assert!(why.contains(reason), "{why}");
}

#[test]
fn any_two_key_holders_give_the_exact_count_and_small_groups_stay_closed() {
    for pair in [[0, 1], [1, 2], [2, 0]] {
        let mut s = setting();
        let given: Vec<_> = pair
            .iter()
            .map(|&i| {
                s.holders[i]
                    .help_decrypt(&s.server.round, &s.server.uploads)
                    .unwrap()
            })
            .collect();
        let counts = s.server.count(&given).unwrap();
        assert_eq!(
            counts.into_iter().collect::<Vec<_>>(),
            [("small".into(), (6, vec![6, 0, 3, 3]))]
        );
    }
}

#[test]
fn one_key_holder_is_not_enough() {
    let mut s = setting();
    let one = s.holders[0]
        .help_decrypt(&s.server.round, &s.server.uploads)
        .unwrap();
    assert_eq!(
        s.server.count(std::slice::from_ref(&one)).unwrap_err().0,
        "2 key holders are needed"
    );
    // The same one twice does not count as two.
    assert_eq!(
        s.server.count(&[one.clone(), one]).unwrap_err().0,
        "2 key holders are needed"
    );
}

#[test]
fn a_single_or_unknown_or_repeated_participant_is_refused() {
    let mut s = setting();
    let all = s.server.uploads.clone();
    assert_refused(&mut s, &all[..1], "no group has 5");
    assert_refused(&mut s, &vec![all[0].clone(); 6], "appears twice");
    let round = s.server.round.clone();
    let invented =
        (0..5).map(|i| Participant::new(&format!("X{i}"), "small").upload(&round, &ANSWERS[5]));
    let mixed: Vec<_> = all[..1].iter().cloned().chain(invented).collect();
    assert_refused(&mut s, &mixed, "unknown");
}

#[test]
fn changed_uploads_are_refused() {
    let mut s = setting();
    let mut edited = s.server.uploads.clone();
    edited[1].answers = edited[0].answers.clone();
    assert_refused(&mut s, &edited, "signature");
    let mut moved = s.server.uploads.clone();
    moved[0].group = "large".into();
    assert_refused(&mut s, &moved, "another group");
}

#[test]
fn another_round_is_refused() {
    let mut s = setting();
    let uploads = s.server.uploads.clone();
    s.server.round.questions[0] = "something else".into();
    assert_refused(&mut s, &uploads, "agreed on");
}

/// The attack that worked on the first version: a member that works with the server sends the
/// answers of S0 times 1000. The sum would then show S0's answers in the thousands.
#[test]
fn a_member_cannot_read_another_one_by_scaling_its_answers() {
    let mut s = setting();
    let round = s.server.round.clone();
    let mut forged = serde_json::to_value(&s.server.uploads[0].answers).unwrap();
    let scaled: Vec<_> = s.server.uploads[0]
        .answers
        .choices_unchecked()
        .iter()
        .map(|c| *c * 1000)
        .collect();
    forged["choices"] = serde_json::to_value(scaled).unwrap();
    let mut uploads = s.server.uploads.clone();
    uploads[5] = s.people[5].sign(&round, serde_json::from_value(forged).unwrap());
    assert_refused(&mut s, &uploads, "no valid proof");
}

#[test]
fn copied_answers_are_refused_whole_or_in_part() {
    let mut s = setting();
    let round = s.server.round.clone();
    let mut uploads = s.server.uploads.clone();
    uploads[5] = s.people[5].sign(&round, uploads[0].answers.clone());
    assert_refused(&mut s, &uploads, "copied");

    let mut mixed = serde_json::to_value(&s.server.uploads[5].answers).unwrap();
    mixed["choices"][2] =
        serde_json::to_value(&s.server.uploads[0].answers).unwrap()["choices"][2].clone();
    uploads[5] = s.people[5].sign(&round, serde_json::from_value(mixed).unwrap());
    assert_refused(&mut s, &uploads, "no valid proof");
}

/// Re-randomising a copy keeps its content and hides that it is one. The proof catches it.
#[test]
fn a_disguised_copy_is_refused() {
    let mut s = setting();
    let round = s.server.round.clone();
    let mut forged = serde_json::to_value(&s.server.uploads[0].answers).unwrap();
    let fresh = |c: &elastic_elgamal::Ciphertext<_>| {
        *c + round
            .keys
            .shared_key()
            .encrypt(0_u64, &mut rand::thread_rng())
    };
    let disguised: Vec<_> = s.server.uploads[0]
        .answers
        .choices_unchecked()
        .iter()
        .map(fresh)
        .collect();
    forged["choices"] = serde_json::to_value(disguised).unwrap();
    let mut uploads = s.server.uploads.clone();
    uploads[5] = s.people[5].sign(&round, serde_json::from_value(forged).unwrap());
    assert_refused(&mut s, &uploads, "no valid proof");
}

/// Otherwise the difference of two sums would be one participant's answers.
#[test]
fn each_round_is_decrypted_once() {
    let mut s = setting();
    let uploads = s.server.uploads.clone();
    s.holders[0]
        .help_decrypt(&s.server.round, &uploads)
        .unwrap();
    assert_refused(&mut s, &uploads[1..], "closed");
}

/// A server that shows each key holder a different list cannot combine what it gets.
#[test]
fn different_lists_for_different_key_holders_give_nothing() {
    let mut s = setting();
    let first = s.holders[0]
        .help_decrypt(&s.server.round, &s.server.uploads)
        .unwrap();
    let second = s.holders[1]
        .help_decrypt(&s.server.round, &s.server.uploads[1..])
        .unwrap();
    assert!(s
        .server
        .count(&[first, second])
        .unwrap_err()
        .0
        .contains("something else"));
}

#[test]
fn a_topic_can_raise_but_not_lower_the_group_size() {
    for (asked, groups) in [(1, 1), (6, 1), (7, 0)] {
        let mut s = setting();
        s.server.round.min_group = asked;
        let round = s.server.round.clone();
        let uploads: Vec<_> = s
            .people
            .iter()
            .zip(ANSWERS.iter().cycle())
            .map(|(p, a)| p.upload(&round, a))
            .collect();
        assert_eq!(
            checked_sums(&round, &uploads, &s.members).unwrap().len(),
            groups,
            "{asked}"
        );
    }
}

#[test]
fn published_shares_have_no_exact_extremes() {
    let p = |kind, percent| Published { kind, percent };
    assert_eq!(
        (publish(0, 5), publish(1, 5)),
        (p("at_most", 20), p("at_most", 20))
    );
    assert_eq!(
        (publish(4, 5), publish(5, 5)),
        (p("at_least", 80), p("at_least", 80))
    );
    assert_eq!(
        (publish(3, 7), publish(2, 9)),
        (p("about", 40), p("about", 20))
    );
}
