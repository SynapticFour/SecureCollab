// SPDX-License-Identifier: Apache-2.0
//! What is asked, who holds the key parts, and who may take part.

use std::collections::HashSet;

use elastic_elgamal::{
    group::Ristretto,
    sharing::{Params, PublicKeySet},
    PublicKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    error::{fail, Code, Result},
    message::{Body, Id, Message},
};

pub const KEY_HOLDERS: usize = 3;
/// Key holders needed to open a sum. One may be missing, one alone can do nothing.
pub const NEEDED: usize = 2;
/// No plan may go below this.
pub const MIN_GROUP: usize = 5;

/// A key holder's public keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Card {
    pub name: String,
    pub signing_key: Id,
    pub exchange_key: Id,
}

impl Body for Card {
    const TYPE: &'static str = "counting/1/card";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    pub text: String,
    /// Empty: yes or no. Otherwise exactly one of these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
}

impl Question {
    /// Encrypted values per participant: one for yes or no, else one per option.
    pub fn slots(&self) -> usize {
        self.options.len().max(1)
    }
}

/// Written and signed by the organiser. Nothing in it can change later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub title: String,
    pub questions: Vec<Question>,
    pub groups: Vec<String>,
    pub min_group: usize,
    pub key_holders: Vec<Card>,
    /// Random, so that two plans with the same content are different.
    pub nonce: Id,
}

impl Body for Plan {
    const TYPE: &'static str = "counting/1/plan";
}

/// Text is shown on screens and in terminals: no control characters, no hidden direction changes.
fn text_ok(text: &str) -> bool {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    !text.trim().is_empty() && text.trim() == text && text.len() <= 1000 && !text.contains(hidden)
}

fn distinct<'a>(texts: impl IntoIterator<Item = &'a String>) -> bool {
    let mut seen = HashSet::new();
    texts.into_iter().all(|t| text_ok(t) && seen.insert(t))
}

impl Plan {
    pub fn open(message: &Message) -> Result<Self> {
        let plan: Self = message.open()?;
        plan.check()?;
        Ok(plan)
    }

    pub fn check(&self) -> Result<()> {
        let malformed = |detail: &str| fail(Code::Malformed, detail);
        if !text_ok(&self.title) {
            return malformed("title: empty, too long or with hidden characters");
        }
        if !(1..=100).contains(&self.questions.len())
            || !distinct(self.questions.iter().map(|q| &q.text))
        {
            return malformed("questions: 1 to 100 different ones are needed");
        }
        if self.questions.iter().any(|q| {
            !q.options.is_empty() && (!(2..=20).contains(&q.options.len()) || !distinct(&q.options))
        }) {
            return malformed("options: 2 to 20 different ones are needed");
        }
        if !(1..=50).contains(&self.groups.len()) || !distinct(&self.groups) {
            return malformed("groups: 1 to 50 different ones are needed");
        }
        if !(MIN_GROUP..=100_000).contains(&self.min_group) {
            return malformed("min_group: at least 5");
        }
        let holders = &self.key_holders;
        let keys: HashSet<_> =
            holders.iter().flat_map(|h| [h.signing_key, h.exchange_key]).collect();
        if holders.len() != KEY_HOLDERS
            || keys.len() != 2 * KEY_HOLDERS
            || !distinct(holders.iter().map(|h| &h.name))
        {
            return malformed("key_holders: three different ones are needed");
        }
        Ok(())
    }

    pub fn slots(&self) -> usize {
        self.questions.iter().map(Question::slots).sum()
    }

    /// Position of a key holder, by its signing key.
    pub fn holder(&self, key: Id) -> Result<usize> {
        match self.key_holders.iter().position(|h| h.signing_key == key) {
            Some(index) => Ok(index),
            None => fail(Code::WrongSigner, "not a key holder of this plan"),
        }
    }
}

/// A key holder has its part and names the public keys that came out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    pub plan: Id,
    /// Public key of each key holder's part. The joint key follows from them.
    pub keys: Vec<Id>,
}

impl Body for Ready {
    const TYPE: &'static str = "counting/1/ready";
}

/// A plan with its joint key, confirmed by all three key holders. Answers can be given.
#[derive(Debug, Clone)]
pub struct Round {
    pub id: Id,
    pub plan: Plan,
    pub organiser: Id,
    pub keys: PublicKeySet<Ristretto>,
}

impl Round {
    pub fn open(plan_message: &Message, ready: &[Message]) -> Result<Self> {
        let plan = Plan::open(plan_message)?;
        let mut confirmed = [false; KEY_HOLDERS];
        let mut keys: Option<Vec<Id>> = None;
        for message in ready {
            let body: Ready = message.open()?;
            if body.plan != plan_message.id() {
                return fail(Code::WrongRound, "ready: belongs to another plan");
            }
            confirmed[plan.holder(message.key)?] = true;
            if *keys.get_or_insert_with(|| body.keys.clone()) != body.keys {
                return fail(Code::Contradiction, "the key holders name different keys");
            }
        }
        let Some(keys) = keys.filter(|_| confirmed == [true; KEY_HOLDERS]) else {
            return fail(Code::Missing, "not all key holders are ready");
        };
        let parsed: Vec<_> =
            keys.iter().filter_map(|k| PublicKey::<Ristretto>::from_bytes(&k.0).ok()).collect();
        let params = Params::new(KEY_HOLDERS, NEEDED);
        let Some(set) = (parsed.len() == keys.len())
            .then(|| PublicKeySet::from_participants(params, parsed).ok())
            .flatten()
        else {
            return fail(Code::Proof, "the public keys do not belong together");
        };
        let mut hash = Sha256::new();
        hash.update(b"counting/1/round");
        hash.update(plan_message.id().0);
        keys.iter().for_each(|k| hash.update(k.0));
        Ok(Self { id: Id(hash.finalize().into()), plan, organiser: plan_message.key, keys: set })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub name: String,
    pub group: String,
    /// Signing key that the member made for this round.
    pub key: Id,
}

/// The end of the answering time, signed by the organiser: who may take part, and which uploads
/// are to be counted. With it everybody counts the same. A higher `version` replaces a lower one,
/// as long as no key holder has confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Closing {
    pub round: Id,
    pub version: u32,
    pub members: Vec<Member>,
    pub uploads: Vec<Id>,
}

impl Body for Closing {
    const TYPE: &'static str = "counting/1/closing";
}

impl Closing {
    pub fn open(message: &Message, round: &Round) -> Result<Self> {
        let closing: Self = message.open()?;
        if message.key != round.organiser {
            return fail(Code::WrongSigner, "closing: not signed by the organiser");
        }
        if closing.round != round.id {
            return fail(Code::WrongRound, "closing: belongs to another round");
        }
        let keys: HashSet<_> = closing.members.iter().map(|m| m.key).collect();
        let uploads: HashSet<_> = closing.uploads.iter().collect();
        if keys.len() != closing.members.len()
            || uploads.len() != closing.uploads.len()
            || !distinct(closing.members.iter().map(|m| &m.name))
            || closing.members.iter().any(|m| !round.plan.groups.contains(&m.group))
        {
            return fail(
                Code::Malformed,
                "closing: names, keys, groups or uploads are not in order",
            );
        }
        Ok(closing)
    }
}
