// SPDX-License-Identifier: Apache-2.0
//! The work of a key holder: create a key part with the two others, check, help once, forget.
//!
//! Nothing here reads a file or talks to a server. [`HolderRound`] is the state to keep between
//! two steps. It contains the key part and must be stored encrypted.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use elastic_elgamal::{
    dkg::{
        ParticipantCollectingCommitments, ParticipantCollectingPolynomials,
        ParticipantExchangingSecrets, PublicInfo,
    },
    group::Ristretto,
    sharing::{ActiveParticipant, Params},
    SecretKey,
};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeR,
    OpModeS, Serializable,
};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    count::{Contribution, GroupShares, Share as DecryptionShare, Tally},
    error::{fail, Code, Error, Result},
    message::{Body, Bytes, Id, Message},
    plan::{Card, Plan, Ready, Round, KEY_HOLDERS, NEEDED},
    rules::{check_distance, Past},
};

type Seal = X25519HkdfSha256;

/// Step 1: a hash of the own public part, before seeing the others.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    plan: Id,
    commitment: Id,
}

impl Body for Commit {
    const TYPE: &'static str = "counting/1/commit";
}

/// Step 2: the public part with a proof of knowing the secret one.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reveal {
    plan: Id,
    /// The three commits as this key holder saw them.
    commits: Vec<Id>,
    part: PublicInfo<'static, Ristretto>,
}

impl Body for Reveal {
    const TYPE: &'static str = "counting/1/reveal";
}

/// Step 3: a secret share for one other key holder, encrypted for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Deal {
    plan: Id,
    reveals: Vec<Id>,
    to: usize,
    sealed: Bytes,
}

impl Body for Deal {
    const TYPE: &'static str = "counting/1/deal";
}

/// The long-term keys of a key holder. Secret.
#[derive(Serialize, Deserialize)]
pub struct Identity {
    name: String,
    signing: Zeroizing<[u8; 32]>,
    exchange: Zeroizing<[u8; 32]>,
}

impl Identity {
    pub fn new<R: RngCore + CryptoRng>(name: &str, rng: &mut R) -> Self {
        let signing = Zeroizing::new(SigningKey::generate(rng).to_bytes());
        let (secret, _) = Seal::gen_keypair(rng);
        let exchange = Zeroizing::new(secret.to_bytes().into());
        Self { name: name.into(), signing, exchange }
    }

    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.signing)
    }

    fn exchange_key(&self) -> <Seal as Kem>::PrivateKey {
        <Seal as Kem>::PrivateKey::from_bytes(&*self.exchange).expect("32 bytes are a key")
    }

    /// The public keys, signed. The organiser puts the content into the plan.
    pub fn card(&self) -> Message {
        let exchange = Seal::sk_to_pk(&self.exchange_key()).to_bytes().into();
        let signing_key = Id(self.signing_key().verifying_key().to_bytes());
        let card = Card { name: self.name.clone(), signing_key, exchange_key: Id(exchange) };
        Message::sign(&self.signing_key(), &card)
    }
}

#[derive(Serialize, Deserialize)]
enum Stage {
    Committed(Box<ParticipantCollectingCommitments<Ristretto>>),
    Revealed(Box<ParticipantCollectingPolynomials<Ristretto>>, Vec<Id>),
    Dealt(Box<ParticipantExchangingSecrets<Ristretto>>, Vec<Id>),
    Ready(Box<ActiveParticipant<Ristretto>>),
    /// The part is gone.
    Closed,
}

/// A key holder's state in one round. Secret until it is closed.
#[derive(Serialize, Deserialize)]
pub struct HolderRound {
    plan: Message,
    index: usize,
    stage: Stage,
    sent: Vec<Message>,
    /// The only list this key holder will ever help with.
    confirmed: Option<Id>,
}

/// Messages of one type from each key holder, by position. Two different ones stop everything.
fn collect<B: Body>(
    plan: &Plan,
    messages: &[Message],
    belongs: impl Fn(&B) -> bool,
) -> Result<BTreeMap<usize, (Id, B)>> {
    let mut found: BTreeMap<usize, (Id, B)> = BTreeMap::new();
    for message in messages.iter().filter(|m| m.kind == B::TYPE) {
        // Others may write into the same place. Only signed messages of key holders matter.
        let Ok(holder) = plan.holder(message.key) else { continue };
        let Ok(body) = message.open::<B>() else { continue };
        if !belongs(&body) {
            continue;
        }
        let id = message.id();
        match found.get(&holder) {
            Some((known, _)) if *known != id => {
                let detail = format!("key holder {} sent two different {}", holder + 1, B::TYPE);
                return fail(Code::Contradiction, detail);
            }
            _ => drop(found.insert(holder, (id, body))),
        }
    }
    Ok(found)
}

fn ids<B>(all: &BTreeMap<usize, (Id, B)>) -> Vec<Id> {
    all.values().map(|(id, _)| *id).collect()
}

fn sealing_context(plan: Id, from: usize, to: usize) -> Vec<u8> {
    [b"counting/1/deal".as_slice(), &plan.0, &[from as u8, to as u8]].concat()
}

impl HolderRound {
    /// Accept a plan. Show it to a person before.
    pub fn join<R: RngCore + CryptoRng>(
        identity: &Identity,
        plan_message: &Message,
        rng: &mut R,
    ) -> Result<Self> {
        let plan = Plan::open(plan_message)?;
        let card: Card = identity.card().open()?;
        let Some(index) = plan.key_holders.iter().position(|h| *h == card) else {
            return fail(Code::WrongSigner, "this plan does not name you with your current keys");
        };
        let params = Params::new(KEY_HOLDERS, NEEDED);
        let party = ParticipantCollectingCommitments::new(params, index, rng);
        let commit = Commit { plan: plan_message.id(), commitment: Id(party.commitment()) };
        let sent = vec![Message::sign(&identity.signing_key(), &commit)];
        Ok(Self {
            plan: plan_message.clone(),
            index,
            stage: Stage::Committed(Box::new(party)),
            sent,
            confirmed: None,
        })
    }

    pub fn plan(&self) -> &Message {
        &self.plan
    }

    /// Everything sent so far. Sending a message again does no harm.
    pub fn sent(&self) -> &[Message] {
        &self.sent
    }

    pub fn has_part(&self) -> bool {
        matches!(self.stage, Stage::Ready(_))
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.stage, Stage::Closed)
    }

    /// Go on with creating the key as far as the messages allow. Returns true if there was
    /// progress. On an error the state is unchanged.
    pub fn advance<R: RngCore + CryptoRng>(
        &mut self,
        identity: &Identity,
        messages: &[Message],
        rng: &mut R,
    ) -> Result<bool> {
        let mut progress = false;
        while let Some((stage, new)) = self.next(identity, messages, rng)? {
            self.stage = stage;
            self.sent.extend(new);
            progress = true;
        }
        Ok(progress)
    }

    fn next<R: RngCore + CryptoRng>(
        &self,
        identity: &Identity,
        messages: &[Message],
        rng: &mut R,
    ) -> Result<Option<(Stage, Vec<Message>)>> {
        let plan = Plan::open(&self.plan)?;
        let plan_id = self.plan.id();
        let key = identity.signing_key();
        // Own messages count even if nobody returns them.
        let all: Vec<_> = messages.iter().chain(&self.sent).cloned().collect();
        let others = (0..KEY_HOLDERS).filter(|i| *i != self.index);
        let blame = |i: usize, what: &str| Error {
            code: Code::Proof,
            detail: format!("key holder {} ({}): {what}", i + 1, plan.key_holders[i].name),
        };

        match &self.stage {
            Stage::Committed(party) => {
                let commits = collect::<Commit>(&plan, &all, |c| c.plan == plan_id)?;
                if commits.len() < KEY_HOLDERS {
                    return Ok(None);
                }
                let mut party = party.clone();
                for i in others {
                    party.insert_commitment(i, commits[&i].1.commitment.0);
                }
                let party = party.finish_commitment_phase();
                let commits = ids(&commits);
                let part = party.public_info().into_owned();
                let reveal = Reveal { plan: plan_id, commits: commits.clone(), part };
                let message = Message::sign(&key, &reveal);
                Ok(Some((Stage::Revealed(Box::new(party), commits), vec![message])))
            }
            Stage::Revealed(party, commits) => {
                let reveals = collect::<Reveal>(&plan, &all, |r| r.plan == plan_id)?;
                if let Some((i, _)) = reveals.iter().find(|(_, (_, r))| r.commits != *commits) {
                    return Err(blame(*i, "saw other messages than we did"));
                }
                if reveals.len() < KEY_HOLDERS {
                    return Ok(None);
                }
                let mut party = party.clone();
                for i in others.clone() {
                    let part = reveals[&i].1.part.clone();
                    // The library reads the first element without looking.
                    if part.polynomial.len() != NEEDED {
                        return Err(blame(i, "the public part has the wrong size"));
                    }
                    party
                        .insert_public_polynomial(i, part)
                        .map_err(|e| blame(i, &e.to_string()))?;
                }
                let party = party.finish_polynomials_phase();
                let reveals = ids(&reveals);
                let mut deals = vec![];
                for to in others {
                    let share = party.secret_share_for_participant(to);
                    let share = Zeroizing::new(share.expose_scalar().to_bytes());
                    let receiver = &plan.key_holders[to].exchange_key.0;
                    let Ok(receiver) = <Seal as Kem>::PublicKey::from_bytes(receiver) else {
                        return Err(blame(to, "the exchange key is not valid"));
                    };
                    let context = sealing_context(plan_id, self.index, to);
                    let sealed = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Seal, _>(
                        &OpModeS::Base,
                        &receiver,
                        &context,
                        &*share,
                        &[],
                        rng,
                    );
                    let Ok((head, body)) = sealed else {
                        return Err(blame(to, "the exchange key is not valid"));
                    };
                    let sealed = Bytes([&head.to_bytes()[..], &body].concat());
                    let deal = Deal { plan: plan_id, reveals: reveals.clone(), to, sealed };
                    deals.push(Message::sign(&key, &deal));
                }
                Ok(Some((Stage::Dealt(Box::new(party), reveals), deals)))
            }
            Stage::Dealt(party, reveals) => {
                let deals =
                    collect::<Deal>(&plan, &all, |d| d.plan == plan_id && d.to == self.index)?;
                if let Some((i, _)) = deals.iter().find(|(_, (_, d))| d.reveals != *reveals) {
                    return Err(blame(*i, "saw other messages than we did"));
                }
                if deals.len() < KEY_HOLDERS - 1 {
                    return Ok(None);
                }
                let mut party = party.clone();
                for (&i, (_, deal)) in &deals {
                    let share = self
                        .unseal(identity, plan_id, i, &deal.sealed.0)
                        .ok_or_else(|| blame(i, "its secret share cannot be read"))?;
                    party.insert_secret_share(i, share).map_err(|e| blame(i, &e.to_string()))?;
                }
                let part = party.complete().map_err(|e| Error {
                    code: Code::Proof,
                    detail: format!("the key parts do not fit together: {e}"),
                })?;
                let keys = part.key_set().participant_keys().iter();
                let keys = keys.map(|k| Id(k.as_bytes().try_into().expect("32 bytes"))).collect();
                let ready = Message::sign(&key, &Ready { plan: plan_id, keys });
                Ok(Some((Stage::Ready(Box::new(part)), vec![ready])))
            }
            Stage::Ready(_) | Stage::Closed => Ok(None),
        }
    }

    fn unseal(
        &self,
        identity: &Identity,
        plan: Id,
        from: usize,
        sealed: &[u8],
    ) -> Option<SecretKey<Ristretto>> {
        let (head, body) = sealed.split_at_checked(32)?;
        let head = <Seal as Kem>::EncappedKey::from_bytes(head).ok()?;
        let context = sealing_context(plan, from, self.index);
        let share = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Seal>(
            &OpModeR::Base,
            &identity.exchange_key(),
            &head,
            &context,
            body,
            &[],
        );
        SecretKey::from_bytes(&Zeroizing::new(share.ok()?))
    }

    /// Say that this is the list to be opened. A key holder says this only once per round; it is
    /// what keeps a dishonest one from making the two others open different lists.
    ///
    /// `today` is in days since 1 January 1970. Save the new state before sending.
    pub fn confirm(
        &mut self,
        identity: &Identity,
        round: &Round,
        tally: &Tally,
        earlier: &[Past],
        today: u64,
    ) -> Result<Message> {
        self.part(round)?;
        if self.confirmed.is_some_and(|list| list != tally.list()) {
            return fail(Code::Contradiction, "you have confirmed another list of this round");
        }
        if tally.large().next().is_none() {
            let detail = format!("no group has {} uploads", round.plan.min_group);
            return fail(Code::TooFew, detail);
        }
        check_distance(&Past::new(round, tally, today), earlier)?;
        let message = Message::sign(&identity.signing_key(), &tally.confirm(round));
        if self.confirmed.is_none() {
            self.confirmed = Some(tally.list());
            self.sent.push(message.clone());
        }
        Ok(message)
    }

    /// The list this key holder has confirmed.
    pub fn confirmed(&self) -> Option<Id> {
        self.confirmed
    }

    fn part(&self, round: &Round) -> Result<&ActiveParticipant<Ristretto>> {
        match &self.stage {
            Stage::Closed => {
                fail(Code::Closed, "you have helped already, your key part is deleted")
            }
            Stage::Ready(part) => {
                let same = part.key_set().participant_keys() == round.keys.participant_keys();
                if same && round.plan == Plan::open(&self.plan)? {
                    Ok(part)
                } else {
                    fail(Code::WrongRound, "this is not the round that you hold a part for")
                }
            }
            _ => fail(Code::Missing, "the key is not finished"),
        }
    }

    /// Help to open the sums of the list that this key holder has confirmed, once. Afterwards the
    /// key part is gone; save the new state before sending.
    ///
    /// Both others must have confirmed the same list. `without` names one that cannot be reached
    /// any more. Only a person may decide this, after trying to reach it on another way than
    /// through the server: otherwise a dishonest key holder could claim towards each of the two
    /// others that the third one is missing, and have two different lists opened.
    ///
    /// Returns the message and the entry to remember for later rounds.
    #[allow(clippy::too_many_arguments)]
    pub fn contribute<R: RngCore + CryptoRng>(
        &mut self,
        identity: &Identity,
        round: &Round,
        tally: &Tally,
        confirms: &[Message],
        without: Option<usize>,
        earlier: &[Past],
        today: u64,
        rng: &mut R,
    ) -> Result<(Message, Past)> {
        let part = self.part(round)?;
        if self.confirmed != Some(tally.list()) {
            return fail(Code::Missing, "you have not confirmed this list");
        }
        let confirmed = tally.confirmed_by(round, confirms)?;
        let absent = (0..KEY_HOLDERS)
            .find(|i| *i != self.index && Some(*i) != without && !confirmed.contains(i));
        if let Some(i) = absent {
            let name = &round.plan.key_holders[i].name;
            return fail(Code::Missing, format!("{name} has not confirmed the same list"));
        }
        // Also for the one to do without: if it has confirmed another list, it is not missing.
        for i in (0..KEY_HOLDERS).filter(|i| *i != self.index) {
            if tally.confirmed_other(round, confirms, i)? {
                let name = &round.plan.key_holders[i].name;
                let detail = format!("{name} has confirmed another list. Stop and call the others");
                return fail(Code::Contradiction, detail);
            }
        }
        let past = Past::new(round, tally, today);
        check_distance(&past, earlier)?;

        let groups = tally.large().map(|(name, group)| {
            let shares = group.sums.iter().map(|sum| {
                let (share, proof) = part.decrypt_share(*sum, rng);
                DecryptionShare { share: Bytes(share.to_bytes()), proof }
            });
            GroupShares { group: name.clone(), shares: shares.collect() }
        });
        let body = Contribution { round: round.id, list: tally.list(), groups: groups.collect() };
        let message = Message::sign(&identity.signing_key(), &body);
        self.stage = Stage::Closed;
        self.sent.push(message.clone());
        Ok((message, past))
    }
}
