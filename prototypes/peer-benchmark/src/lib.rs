// SPDX-License-Identifier: Apache-2.0
//! Peer comparison of yes/no answers that no single party can read.
//!
//! - [`Participant`] encrypts its own answers, proves that each is 0 or 1, and signs.
//! - [`Server`] stores uploads and joins what the key holders return. It has no key.
//! - [`KeyHolder`] holds one of three key parts. Any two are needed.
//!
//! The rule that protects a participant is enforced by every key holder, not by the server: a
//! key holder checks all uploads and adds them up itself, and only then helps to decrypt that
//! sum, once per round.
//!
//! Counting works on encrypted answers because ElGamal encryption is additively homomorphic.
//! Encryption, proofs and key parts come from `elastic-elgamal` and are used as provided.

use std::collections::{BTreeMap, HashMap, HashSet};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use elastic_elgamal::{
    app::{ChoiceParams, EncryptedChoice, MultiChoice},
    dkg::ParticipantCollectingCommitments,
    group::Ristretto,
    sharing::{ActiveParticipant, Params, PublicKeySet},
    CandidateDecryption, Ciphertext, DiscreteLogTable, LogEqualityProof,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// No topic may go below this group size.
pub const MIN_GROUP: usize = 5;
pub const KEY_HOLDERS: usize = 3;
pub const NEEDED: usize = 2;

/// A request that was declined, with the reason.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused(pub String);

fn refuse<T>(reason: impl Into<String>) -> Result<T, Refused> {
    Err(Refused(reason.into()))
}

pub type Answers = EncryptedChoice<Ristretto, MultiChoice>;
type Sum = Vec<Ciphertext<Ristretto>>;
/// One key holder's contribution: for each group and question a decryption share and its proof.
pub type Shares = BTreeMap<String, Vec<(Vec<u8>, LogEqualityProof<Ristretto>)>>;

/// One comparison. The key belongs to this round only.
#[derive(Debug, Clone, Serialize)]
pub struct Round {
    pub id: String,
    pub questions: Vec<String>,
    pub min_group: usize,
    pub keys: PublicKeySet<Ristretto>,
}

impl Round {
    fn digest(&self) -> [u8; 32] {
        Sha256::digest(serde_json::to_vec(self).expect("a round can be written as JSON")).into()
    }

    pub fn params(&self) -> ChoiceParams<Ristretto, MultiChoice> {
        ChoiceParams::multi(self.keys.shared_key().clone(), self.questions.len())
    }
}

/// What leaves a participant. Name and group are readable, the answers are not.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Upload {
    pub name: String,
    pub group: String,
    pub answers: Answers,
    pub signature: Vec<u8>,
}

impl Upload {
    fn signed_bytes(&self, round: &Round) -> Vec<u8> {
        serde_json::to_vec(&(round.digest(), &self.name, &self.group, &self.answers))
            .expect("an upload can be written as JSON")
    }
}

/// Who takes part: name, then group and signature key. Each key holder checks its own list.
pub type Members = HashMap<String, (String, VerifyingKey)>;

pub struct Participant {
    pub name: String,
    pub group: String,
    signing_key: SigningKey,
}

impl Participant {
    pub fn new(name: &str, group: &str) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self {
            name: name.into(),
            group: group.into(),
            signing_key,
        }
    }

    pub fn identity(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn upload(&self, round: &Round, answers: &[bool]) -> Upload {
        self.sign(
            round,
            EncryptedChoice::new(&round.params(), answers, &mut OsRng),
        )
    }

    /// Sign anything. Public, so that the tests can play a cheating participant.
    pub fn sign(&self, round: &Round, answers: Answers) -> Upload {
        let (name, group) = (self.name.clone(), self.group.clone());
        let mut upload = Upload {
            name,
            group,
            answers,
            signature: vec![],
        };
        upload.signature = self.signing_key.sign(&upload.signed_bytes(round)).to_vec();
        upload
    }
}

pub struct KeyHolder {
    pub name: String,
    members: Members,
    round: [u8; 32],
    part: Option<ActiveParticipant<Ristretto>>,
}

impl KeyHolder {
    pub fn index(&self) -> Option<usize> {
        self.part.as_ref().map(ActiveParticipant::index)
    }

    /// Help to decrypt the sum of each group. Works once, then the key part is gone.
    pub fn help_decrypt(
        &mut self,
        round: &Round,
        uploads: &[Upload],
    ) -> Result<(usize, Shares), Refused> {
        let Some(part) = &self.part else {
            return refuse("this round is closed, the key part is deleted");
        };
        if round.digest() != self.round {
            return refuse("this is not the round that was agreed on");
        }
        let sums = checked_sums(round, uploads, &self.members)?;
        if sums.is_empty() {
            return refuse(format!("no group has {} participants", round.min_group));
        }
        let mut shares = Shares::new();
        for (group, (_, sum)) in sums {
            let partial = |c: &Ciphertext<Ristretto>| {
                let (share, proof) = part.decrypt_share(*c, &mut OsRng);
                (share.to_bytes(), proof)
            };
            shares.insert(group, sum.iter().map(partial).collect());
        }
        let index = part.index();
        self.part = None;
        Ok((index, shares))
    }
}

/// Check every upload and add up each group that is large enough. One bad upload stops all.
pub fn checked_sums(
    round: &Round,
    uploads: &[Upload],
    members: &Members,
) -> Result<BTreeMap<String, (usize, Sum)>, Refused> {
    let params = round.params();
    let mut names = HashSet::new();
    let mut seen = HashSet::new();
    let mut sums: BTreeMap<String, (usize, Sum)> = BTreeMap::new();
    for upload in uploads {
        let name = &upload.name;
        if !names.insert(name) {
            return refuse(format!("{name} appears twice"));
        }
        let Some((group, key)) = members.get(name) else {
            return refuse(format!("{name} is unknown"));
        };
        if *group != upload.group {
            return refuse(format!("{name} is in another group"));
        }
        let signed = Signature::from_slice(&upload.signature)
            .is_ok_and(|s| key.verify(&upload.signed_bytes(round), &s).is_ok());
        if !signed {
            return refuse(format!("{name}: the signature does not match"));
        }
        // The proof: every answer is 0 or 1, and the sender knows which.
        let Ok(answers) = upload.answers.verify(&params) else {
            return refuse(format!(
                "{name}: no valid proof that the answers are yes or no"
            ));
        };
        // A proof does not name its sender, so a plain copy would pass. Honest uploads never
        // share a random element.
        if !answers
            .iter()
            .all(|c| seen.insert(c.random_element().compress().to_bytes()))
        {
            return refuse(format!("{name}: the answers are copied"));
        }
        match sums.get_mut(group) {
            Some((size, sum)) => {
                *size += 1;
                sum.iter_mut().zip(answers).for_each(|(s, a)| *s += *a);
            }
            None => {
                sums.insert(group.clone(), (1, answers.to_vec()));
            }
        }
    }
    sums.retain(|_, (size, _)| *size >= round.min_group.max(MIN_GROUP));
    Ok(sums)
}

/// Create the joint key. Each key holder commits to its part before it sees the others, and
/// proves that it knows it, so nobody can swap the joint key for an own one.
///
/// Here all three run in one process. In reality each step is a message, and the secret shares
/// need a private channel between two key holders.
pub fn create_round(
    id: &str,
    questions: Vec<String>,
    min_group: usize,
    holders: [&str; KEY_HOLDERS],
    members: &Members,
) -> Result<(Round, Vec<KeyHolder>), Refused> {
    let failed = |e: &dyn std::fmt::Display| Refused(format!("key creation stopped: {e}"));
    let params = Params::new(KEY_HOLDERS, NEEDED);
    let others = || {
        (0..KEY_HOLDERS)
            .flat_map(|i| (0..KEY_HOLDERS).map(move |j| (i, j)))
            .filter(|(i, j)| i != j)
    };

    let mut parties: Vec<_> = (0..KEY_HOLDERS)
        .map(|i| ParticipantCollectingCommitments::<Ristretto>::new(params, i, &mut OsRng))
        .collect();
    let commitments: Vec<_> = parties.iter().map(|p| p.commitment()).collect();
    others().for_each(|(i, j)| parties[i].insert_commitment(j, commitments[j]));

    let mut parties: Vec<_> = parties
        .into_iter()
        .map(|p| p.finish_commitment_phase())
        .collect();
    let infos: Vec<_> = parties
        .iter()
        .map(|p| p.public_info().into_owned())
        .collect();
    for (i, j) in others() {
        parties[i]
            .insert_public_polynomial(j, infos[j].clone())
            .map_err(|e| failed(&e))?;
    }

    let mut parties: Vec<_> = parties
        .into_iter()
        .map(|p| p.finish_polynomials_phase())
        .collect();
    for (i, j) in others() {
        let share = parties[j].secret_share_for_participant(i);
        parties[i]
            .insert_secret_share(j, share)
            .map_err(|e| failed(&e))?;
    }
    let parts: Vec<_> = parties
        .into_iter()
        .map(|p| p.complete())
        .collect::<Result<_, _>>()
        .map_err(|e| failed(&e))?;

    let round = Round {
        id: id.into(),
        questions,
        min_group,
        keys: parts[0].key_set().clone(),
    };
    let holders = holders
        .into_iter()
        .zip(parts)
        .map(|(name, part)| KeyHolder {
            name: name.into(),
            members: members.clone(),
            round: round.digest(),
            part: Some(part),
        })
        .collect();
    Ok((round, holders))
}

/// A rounded share for publication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Published {
    pub kind: &'static str,
    pub percent: usize,
}

/// Coarsen a count. "All" or "none" would reveal every answer, and with "all but one" the one
/// knows the answers of all others. Both ends are therefore only given as a limit.
pub fn publish(count: usize, size: usize) -> Published {
    if count <= 1 {
        Published {
            kind: "at_most",
            percent: 100_usize.div_ceil(size),
        }
    } else if count + 1 >= size {
        Published {
            kind: "at_least",
            percent: 100 * (size - 1) / size,
        }
    } else {
        Published {
            kind: "about",
            percent: (100 * count + 5 * size) / (10 * size) * 10,
        }
    }
}

/// Collects uploads and publishes results. Everything here may be stolen.
pub struct Server {
    pub round: Round,
    pub uploads: Vec<Upload>,
    members: Members,
}

impl Server {
    pub fn new(round: Round, members: Members) -> Self {
        Self {
            round,
            uploads: vec![],
            members,
        }
    }

    /// Exact counts per group, from the contributions of at least two key holders.
    pub fn count(
        &self,
        contributions: &[(usize, Shares)],
    ) -> Result<BTreeMap<String, (usize, Vec<usize>)>, Refused> {
        let keys = &self.round.keys;
        let mut result = BTreeMap::new();
        for (group, (size, sum)) in checked_sums(&self.round, &self.uploads, &self.members)? {
            let table = DiscreteLogTable::<Ristretto>::new(0..=size as u64);
            let mut counts = vec![];
            for (q, ciphertext) in sum.iter().enumerate() {
                let mut verified = BTreeMap::new();
                for (index, shares) in contributions {
                    let share = shares.get(&group).and_then(|s| s.get(q));
                    let checked = share.and_then(|(bytes, proof)| {
                        let candidate = CandidateDecryption::from_bytes(bytes)?;
                        keys.verify_share(candidate, *ciphertext, *index, proof)
                            .ok()
                    });
                    let Some(checked) = checked else {
                        return refuse(format!("key holder {index} helped with something else"));
                    };
                    verified.insert(*index, checked);
                }
                let count = keys
                    .params()
                    .combine_shares(verified)
                    .and_then(|d| d.decrypt(*ciphertext, &table));
                let Some(count) = count else {
                    return refuse(format!("{NEEDED} key holders are needed"));
                };
                counts.push(count as usize);
            }
            result.insert(group, (size, counts));
        }
        Ok(result)
    }
}
