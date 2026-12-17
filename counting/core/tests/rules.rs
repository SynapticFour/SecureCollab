// SPDX-License-Identifier: Apache-2.0
//! Rounds that are too close to each other.

mod common;

use std::collections::BTreeSet;

use common::*;
use encrypted_counting::{
    rules::{check_distance, Past, DAYS_APART},
    *,
};

fn past(day: u64, groups: &[&[u32]]) -> Past {
    Past {
        round: Id(rand::random()),
        title: "earlier".into(),
        day,
        questions: BTreeSet::from(["backup?".into()]),
        groups: groups.iter().map(|g| g.iter().map(|n| format!("firm {n}")).collect()).collect(),
    }
}

#[test]
fn the_difference_of_two_rounds_must_not_point_at_a_few() {
    let earlier = [past(0, &[&[1, 2, 3, 4, 5, 6]])];
    let check = |day, groups: &[&[u32]]| check_distance(&past(day, groups), &earlier);
    let refused = Err(Code::TooSimilar);
    let code = |r: Result<()>| r.map_err(|e| e.code);

    // One joined, one left, one replaced.
    assert_eq!(code(check(1, &[&[1, 2, 3, 4, 5, 6, 7]])), refused);
    assert_eq!(code(check(1, &[&[1, 2, 3, 4, 5]])), refused);
    assert_eq!(code(check(1, &[&[1, 2, 3, 4, 5, 7]])), refused);
    // Other groups, but together one more.
    assert_eq!(code(check(1, &[&[1, 2, 3], &[4, 5, 6, 7]])), refused);
    // The same ones, five more, or entirely others.
    assert_eq!(code(check(1, &[&[1, 2, 3, 4, 5, 6]])), Ok(()));
    assert_eq!(code(check(1, &[&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]])), Ok(()));
    assert_eq!(code(check(1, &[&[7, 8, 9, 10, 11]])), Ok(()));
    // Next year.
    assert_eq!(code(check(DAYS_APART, &[&[1, 2, 3, 4, 5, 6, 7]])), Ok(()));
    // Other questions.
    let mut other = past(1, &[&[1, 2, 3, 4, 5, 6, 7]]);
    other.questions = BTreeSet::from(["something else".into()]);
    assert_eq!(code(check_distance(&other, &earlier)), Ok(()));
}

#[test]
fn a_key_holder_remembers_and_refuses() {
    let mut first = World::new();
    let tally = first.tally();
    let memory = [Past::new(&first.round, &tally, 100)];
    // Confirming the same round again is not too close to itself.
    first.try_confirm(0, &tally, &memory, 101).unwrap();

    let mut second = World::new();
    let uploads = second.uploads[1..].to_vec();
    let tally = second.tally_of(&uploads);
    assert_eq!(code(second.try_confirm(0, &tally, &memory, 130)), Code::TooSimilar);
    second.try_confirm(0, &tally, &memory, 100 + DAYS_APART).unwrap();
}
