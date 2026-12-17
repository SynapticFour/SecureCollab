// SPDX-License-Identifier: Apache-2.0
//! All messages of one round, in any order and from any place. A board is not trusted: what does
//! not belong to the round or is not signed by the right party is ignored.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::{
    count::{publish, Confirm, Contribution, GroupCount, Published, Tally},
    error::{fail, Code, Result},
    message::{Body, Id, Message},
    plan::{Closing, Plan, Ready, Round},
    Upload,
};

pub struct Board {
    pub plan: Message,
    messages: Vec<Message>,
}

/// The result of a round, checked from the first message to the last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outcome {
    pub round: Id,
    pub title: String,
    pub list: Id,
    pub accepted: usize,
    pub rejected: usize,
    /// Names of the key holders that opened the sums.
    pub opened_by: Vec<String>,
    /// Exact counts. Not for publication.
    pub exact: Vec<GroupCount>,
    pub published: Vec<PublishedGroup>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PublishedGroup {
    pub group: String,
    /// Per question and value. None: the group is too small.
    pub shares: Option<Vec<Vec<Published>>>,
}

impl Board {
    /// `plan` picks one if there are messages of several rounds.
    pub fn new(messages: Vec<Message>, plan: Option<Id>) -> Result<Self> {
        let plans: BTreeMap<Id, &Message> = messages
            .iter()
            .filter(|m| m.kind == Plan::TYPE && Plan::open(m).is_ok())
            .map(|m| (m.id(), m))
            .filter(|(id, _)| plan.is_none_or(|p| p == *id))
            .collect();
        let found: Vec<_> = plans.into_values().cloned().collect();
        match <[Message; 1]>::try_from(found) {
            Ok([plan]) => Ok(Self { plan, messages }),
            Err(none) if none.is_empty() => fail(Code::Missing, "there is no plan"),
            Err(_) => fail(Code::Contradiction, "there are several plans, name one"),
        }
    }

    pub fn messages(&self) -> &[Message] {
        &self.messages
    }

    fn of<B: Body>(&self) -> impl Iterator<Item = (&Message, B)> {
        self.messages
            .iter()
            .filter(|m| m.kind == B::TYPE)
            .filter_map(|m| m.open::<B>().ok().map(|b| (m, b)))
    }

    pub fn round(&self) -> Result<Round> {
        let plan = Plan::open(&self.plan)?;
        let ready: Vec<_> = self
            .of::<Ready>()
            .filter(|(m, r)| r.plan == self.plan.id() && plan.holder(m.key).is_ok())
            .map(|(m, _)| m.clone())
            .collect();
        Round::open(&self.plan, &ready)
    }

    /// The closing with the highest version.
    pub fn closing(&self, round: &Round) -> Result<Message> {
        let valid: BTreeMap<_, _> = self
            .of::<Closing>()
            .filter(|(m, _)| Closing::open(m, round).is_ok())
            .map(|(m, b)| ((b.version, m.id()), m))
            .collect();
        let Some(((version, id), message)) = valid.last_key_value() else {
            return fail(Code::Missing, "the organiser has not closed the round");
        };
        if valid.keys().any(|(v, i)| v == version && i != id) {
            return fail(Code::Contradiction, "two different closings with one version");
        }
        Ok((*message).clone())
    }

    /// Valid uploads of this round, whoever sent them. For the organiser, before the closing.
    pub fn uploads(&self, round: &Round) -> Vec<Message> {
        self.of::<Upload>()
            .filter(|(m, u)| u.round == round.id && u.check(round, m.key).is_ok())
            .map(|(m, _)| m.clone())
            .collect()
    }

    pub fn tally(&self, round: &Round) -> Result<Tally> {
        Tally::new(round, &self.closing(round)?, &self.messages)
    }

    pub fn confirms(&self, round: &Round) -> Vec<Message> {
        self.of::<Confirm>()
            .filter(|(m, b)| b.round == round.id && round.plan.holder(m.key).is_ok())
            .map(|(m, _)| m.clone())
            .collect()
    }

    /// Open the sums from the messages of two key holders.
    pub fn outcome(&self) -> Result<Outcome> {
        let round = self.round()?;
        let tally = self.tally(&round)?;
        let list = tally.list();
        let mut ids = BTreeSet::new();
        let help: Vec<_> = self
            .of::<Contribution>()
            .filter(|(m, b)| {
                b.round == round.id
                    && b.list == list
                    && round.plan.holder(m.key).is_ok()
                    && ids.insert(m.id())
            })
            .map(|(m, _)| m.clone())
            .collect();
        let exact = tally.open(&round, &help)?;
        let share = |size: usize, counts: &Vec<Vec<usize>>| {
            counts.iter().map(|q| q.iter().map(|c| publish(*c, size)).collect()).collect()
        };
        let published = exact
            .iter()
            .map(|g| PublishedGroup {
                group: g.group.clone(),
                shares: g.counts.as_ref().map(|c| share(g.size, c)),
            })
            .collect();
        let holders = help.iter().filter_map(|m| round.plan.holder(m.key).ok());
        Ok(Outcome {
            round: round.id,
            title: round.plan.title.clone(),
            list,
            accepted: tally.accepted.len(),
            rejected: tally.rejected.len(),
            opened_by: holders.map(|i| round.plan.key_holders[i].name.clone()).collect(),
            exact,
            published,
        })
    }
}
