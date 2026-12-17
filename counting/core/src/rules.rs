// SPDX-License-Identifier: Apache-2.0
//! Rules between rounds.
//!
//! Two results can be subtracted. If last month five firms took part and now the same five and
//! one more, the difference is the answers of the new one. A key holder therefore remembers the
//! rounds it helped with and refuses a round that is too close to one of them.
//!
//! This catches the common cases. It is not complete: results of many different rounds can be
//! combined in more ways, and a key holder only knows its own rounds.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{
    count::Tally,
    error::{fail, Code, Result},
    message::Id,
    plan::{Round, MIN_GROUP},
};

/// After this time answers have changed enough, and the same question may be asked again with
/// slightly different members. Yearly comparisons are the normal case.
pub const DAYS_APART: u64 = 270;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Past {
    pub round: Id,
    pub title: String,
    /// Days since 1 January 1970, by the clock of the key holder.
    pub day: u64,
    pub questions: BTreeSet<String>,
    /// Members whose answers were opened, per group.
    pub groups: Vec<BTreeSet<String>>,
}

fn plain(name: &str) -> String {
    name.to_lowercase()
}

impl Past {
    pub fn new(round: &Round, tally: &Tally, day: u64) -> Self {
        let groups = tally
            .large()
            .map(|(name, _)| tally.present[name].iter().map(|m| plain(m)).collect())
            .collect();
        Self {
            round: round.id,
            title: round.plan.title.clone(),
            day,
            questions: round.plan.questions.iter().map(|q| plain(&q.text)).collect(),
            groups,
        }
    }

    /// Every group, and all of them together.
    fn sets(&self) -> Vec<BTreeSet<&String>> {
        let mut sets: Vec<BTreeSet<_>> = self.groups.iter().map(|g| g.iter().collect()).collect();
        if sets.len() > 1 {
            sets.push(self.groups.iter().flatten().collect());
        }
        sets
    }
}

/// Refuse `new` if a result of it, minus a result of an earlier round with a common question,
/// would be about one to four members.
pub fn check_distance(new: &Past, earlier: &[Past]) -> Result<()> {
    let few = |n: usize| (1..MIN_GROUP).contains(&n);
    for past in earlier {
        let recent = new.day < past.day.saturating_add(DAYS_APART);
        if past.round == new.round || !recent || past.questions.is_disjoint(&new.questions) {
            continue;
        }
        for a in new.sets() {
            for b in past.sets() {
                let overlap = !a.is_disjoint(&b);
                if overlap && (few(a.difference(&b).count()) || few(b.difference(&a).count())) {
                    let detail = format!("too close to the round \"{}\"", past.title);
                    return fail(Code::TooSimilar, detail);
                }
            }
        }
    }
    Ok(())
}
