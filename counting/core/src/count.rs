// SPDX-License-Identifier: Apache-2.0
//! From uploads to counts. Everything here needs no secret: a key holder runs it before it
//! helps, and anybody who has the messages can run it afterwards.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use elastic_elgamal::{
    group::Ristretto, CandidateDecryption, Ciphertext, DiscreteLogTable, LogEqualityProof,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    answers::Upload,
    error::{fail, Code, Result},
    message::{Body, Bytes, Id, Message},
    plan::{Closing, Round, NEEDED},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rejected {
    pub upload: Id,
    pub reason: String,
}

/// A key holder has checked the uploads and names those that count. It says this once per round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirm {
    pub round: Id,
    pub closing: Id,
    /// Sorted.
    pub accepted: Vec<Id>,
    pub rejected: Vec<Rejected>,
}

impl Body for Confirm {
    const TYPE: &'static str = "counting/1/confirm";
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Share {
    pub share: Bytes,
    pub proof: LogEqualityProof<Ristretto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupShares {
    pub group: String,
    /// One per value, in the order of the questions.
    pub shares: Vec<Share>,
}

/// A key holder's help to open the sums of exactly one list.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contribution {
    pub round: Id,
    pub list: Id,
    pub groups: Vec<GroupShares>,
}

impl Body for Contribution {
    const TYPE: &'static str = "counting/1/contribution";
}

pub(crate) struct Group {
    pub size: usize,
    pub sums: Vec<Ciphertext<Ristretto>>,
}

/// The uploads that count, and their encrypted sums.
pub struct Tally {
    pub closing: Id,
    pub accepted: Vec<Id>,
    pub rejected: Vec<Rejected>,
    /// Names of those whose upload counts, per group.
    pub present: BTreeMap<String, BTreeSet<String>>,
    pub(crate) groups: BTreeMap<String, Group>,
    min_group: usize,
}

impl Tally {
    /// Check the uploads that the organiser has named, and add them up. One that is not in order
    /// is left out with the reason, so it cannot stop the round. The result depends only on the
    /// closing: others in `uploads` are ignored, a missing one is an error.
    pub fn new(round: &Round, closing_message: &Message, uploads: &[Message]) -> Result<Self> {
        let closing = Closing::open(closing_message, round)?;
        let by_key: HashMap<_, _> = closing.members.iter().map(|m| (m.key, m)).collect();

        let given: HashMap<Id, &Message> = uploads.iter().map(|u| (u.id(), u)).collect();
        let named: BTreeSet<Id> = closing.uploads.iter().copied().collect();
        let mut opened = vec![];
        for id in named {
            let Some(message) = given.get(&id) else {
                return fail(Code::Missing, format!("the upload {id} is not here"));
            };
            opened.push((id, message.key, message.open::<Upload>()));
        }
        let mut per_key: HashMap<Id, usize> = HashMap::new();
        for (_, key, upload) in &opened {
            if upload.is_ok() {
                *per_key.entry(*key).or_default() += 1;
            }
        }

        let mut tally = Self {
            closing: closing_message.id(),
            accepted: vec![],
            rejected: vec![],
            present: BTreeMap::new(),
            groups: BTreeMap::new(),
            min_group: round.plan.min_group,
        };
        let mut seen = HashSet::new();
        for (id, key, upload) in opened {
            let checked = upload.and_then(|upload| {
                let member = match by_key.get(&key) {
                    Some(member) if member.group == upload.group => *member,
                    _ => return fail(Code::NotAMember, "not on the list, or in another group"),
                };
                if per_key.get(&key).copied().unwrap_or(0) > 1 {
                    return fail(Code::Duplicate, "more than one upload");
                }
                upload.check(round, key)?;
                let elements: Vec<_> =
                    upload.values().map(|c| c.random_element().compress().to_bytes()).collect();
                if elements.iter().any(|e| seen.contains(e)) {
                    return fail(Code::Duplicate, "values appear twice");
                }
                seen.extend(elements);
                Ok((member, upload))
            });
            let (member, upload) = match checked {
                Ok(checked) => checked,
                Err(e) => {
                    let reason = e.code.as_str().into();
                    tally.rejected.push(Rejected { upload: id, reason });
                    continue;
                }
            };
            tally.accepted.push(id);
            tally.present.entry(member.group.clone()).or_default().insert(member.name.clone());
            let group = tally.groups.entry(member.group.clone()).or_insert_with(|| Group {
                size: 0,
                sums: vec![Ciphertext::zero(); round.plan.slots()],
            });
            group.size += 1;
            group.sums.iter_mut().zip(upload.values()).for_each(|(sum, v)| *sum += *v);
        }
        Ok(tally)
    }

    /// Groups that are large enough to be opened.
    pub(crate) fn large(&self) -> impl Iterator<Item = (&String, &Group)> {
        self.groups.iter().filter(|(_, g)| g.size >= self.min_group)
    }

    /// Name of the list: the closing and the uploads that count.
    pub fn list(&self) -> Id {
        let mut hash = Sha256::new();
        hash.update(b"counting/1/list");
        hash.update(self.closing.0);
        self.accepted.iter().for_each(|id| hash.update(id.0));
        Id(hash.finalize().into())
    }

    pub fn confirm(&self, round: &Round) -> Confirm {
        Confirm {
            round: round.id,
            closing: self.closing,
            accepted: self.accepted.clone(),
            rejected: self.rejected.clone(),
        }
    }

    /// Key holders (by position) that have confirmed exactly this list.
    pub fn confirmed_by(&self, round: &Round, confirms: &[Message]) -> Result<BTreeSet<usize>> {
        let mut holders = BTreeSet::new();
        for message in confirms {
            let body: Confirm = message.open()?;
            let holder = round.plan.holder(message.key)?;
            if body.round != round.id {
                return fail(Code::WrongRound, "confirm: belongs to another round");
            }
            if body.closing == self.closing && body.accepted == self.accepted {
                holders.insert(holder);
            }
        }
        Ok(holders)
    }

    /// Whether a key holder has confirmed a list other than this one.
    #[cfg(feature = "holder")]
    pub(crate) fn confirmed_other(
        &self,
        round: &Round,
        confirms: &[Message],
        holder: usize,
    ) -> Result<bool> {
        for message in confirms {
            let body: Confirm = message.open()?;
            let same = body.closing == self.closing && body.accepted == self.accepted;
            if round.plan.holder(message.key)? == holder && body.round == round.id && !same {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Open the sums with the help of at least two key holders. Checks every step.
    pub fn open(&self, round: &Round, contributions: &[Message]) -> Result<Vec<GroupCount>> {
        let list = self.list();
        let mut help: BTreeMap<usize, Contribution> = BTreeMap::new();
        for message in contributions {
            let body: Contribution = message.open()?;
            let holder = round.plan.holder(message.key)?;
            if body.round != round.id || body.list != list {
                return fail(Code::WrongRound, "contribution: was made for another list");
            }
            if help.insert(holder, body).is_some() {
                return fail(Code::Contradiction, "two contributions of one key holder");
            }
        }
        if help.len() < NEEDED {
            return fail(Code::Missing, "two key holders are needed");
        }
        for (holder, body) in &help {
            let given: Vec<_> = body.groups.iter().map(|g| (&g.group, g.shares.len())).collect();
            let wanted: Vec<_> = self.large().map(|(name, g)| (name, g.sums.len())).collect();
            if given != wanted {
                let detail = format!("contribution of key holder {}: wrong groups", holder + 1);
                return fail(Code::Proof, detail);
            }
        }
        let mut result = vec![];
        for name in &round.plan.groups {
            let group = self.groups.get(name);
            let size = group.map_or(0, |g| g.size);
            let position = self.large().position(|(large, _)| large == name);
            let counts = match (group, position) {
                (Some(group), Some(position)) => Some(open_group(round, group, position, &help)?),
                _ => None,
            };
            result.push(GroupCount { group: name.clone(), size, counts });
        }
        Ok(result)
    }
}

fn open_group(
    round: &Round,
    group: &Group,
    position: usize,
    help: &BTreeMap<usize, Contribution>,
) -> Result<Vec<Vec<usize>>> {
    let table = DiscreteLogTable::<Ristretto>::new(0..=group.size as u64);
    let mut values = Vec::with_capacity(group.sums.len());
    for (i, sum) in group.sums.iter().enumerate() {
        let mut verified = vec![];
        for (&holder, body) in help {
            let given = &body.groups[position].shares[i];
            let share = CandidateDecryption::from_bytes(&given.share.0)
                .and_then(|c| round.keys.verify_share(c, *sum, holder, &given.proof).ok());
            let Some(share) = share else {
                let detail = format!("contribution of key holder {}: value {}", holder + 1, i + 1);
                return fail(Code::Proof, detail);
            };
            verified.push((holder, share));
        }
        let opened =
            round.keys.params().combine_shares(verified).and_then(|d| d.decrypt(*sum, &table));
        match opened {
            Some(value) => values.push(value as usize),
            // Cannot happen while the proofs hold.
            None => return fail(Code::Proof, "a sum is larger than the group"),
        }
    }
    let mut rest = values.as_slice();
    let mut counts = vec![];
    for question in &round.plan.questions {
        let (head, tail) = rest.split_at(question.slots());
        counts.push(head.to_vec());
        rest = tail;
    }
    Ok(counts)
}

/// Exact counts of one group. Not for publication, see [`publish`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupCount {
    pub group: String,
    pub size: usize,
    /// Per question: the number of yes, or the number per option. None if the group is too small.
    pub counts: Option<Vec<Vec<usize>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    AtMost,
    About,
    AtLeast,
}

/// A coarse share for publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Published {
    pub kind: Kind,
    pub percent: usize,
}

/// Coarsen a count. "All" and "none" would reveal every answer, and with "all but one" the one
/// knows the answers of all others. Both ends are therefore only given as a limit, the rest in
/// steps of ten.
pub fn publish(count: usize, size: usize) -> Published {
    if count <= 1 {
        Published { kind: Kind::AtMost, percent: 100_usize.div_ceil(size.max(1)) }
    } else if count + 1 >= size {
        Published { kind: Kind::AtLeast, percent: 100 * (size - 1) / size }
    } else {
        Published { kind: Kind::About, percent: (100 * count + 5 * size) / (10 * size) * 10 }
    }
}
