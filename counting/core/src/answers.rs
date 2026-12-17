// SPDX-License-Identifier: Apache-2.0
//! Encrypted answers with their proofs.
//!
//! Each value is an ElGamal ciphertext of 0 or 1 with a range proof. For "one of several" a
//! second proof shows that the values add up to exactly 1. All proofs include the round, the
//! sender, its group and the place of the value. A copy under another name, in another group or
//! at another question is therefore not valid, even if the original was never shown to anybody.

use ed25519_dalek::SigningKey;
use elastic_elgamal::{
    group::{ElementOps, Ristretto},
    Ciphertext, CiphertextWithValue, LogEqualityProof, PreparedRange, RangeDecomposition,
    RangeProof, SecretKey,
};
use merlin::Transcript;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    error::{fail, Code, Result},
    message::{Body, Id, Message},
    plan::Round,
};

/// One answer: for yes or no 1 or 0, else the position of the option.
pub type Answer = usize;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    pub value: Ciphertext<Ristretto>,
    pub proof: RangeProof<Ristretto>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Encrypted {
    pub slots: Vec<Slot>,
    /// Only for "one of several".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sum: Option<LogEqualityProof<Ristretto>>,
}

/// What leaves a participant. The group is readable, the answers are not.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upload {
    pub round: Id,
    pub group: String,
    pub answers: Vec<Encrypted>,
}

impl Body for Upload {
    const TYPE: &'static str = "counting/1/upload";
}

fn transcript(round: &Round, sender: Id, group: &str, question: usize) -> Transcript {
    let mut t = Transcript::new(b"counting/1/answer");
    t.append_message(b"round", &round.id.0);
    t.append_message(b"sender", &sender.0);
    t.append_message(b"group", group.as_bytes());
    t.append_u64(b"question", question as u64);
    t
}

fn slot_transcript(base: &Transcript, slot: usize) -> Transcript {
    let mut t = base.clone();
    t.append_u64(b"slot", slot as u64);
    t
}

fn sum_transcript(base: &Transcript) -> Transcript {
    let mut t = base.clone();
    t.append_message(b"sum", b"one");
    t
}

fn bit() -> PreparedRange<Ristretto> {
    RangeDecomposition::optimal(2).into()
}

/// Encrypt, prove and sign. The message's [`Message::id`] is the participant's receipt.
pub fn make_upload<R: RngCore + CryptoRng>(
    round: &Round,
    key: &SigningKey,
    group: &str,
    answers: &[Answer],
    rng: &mut R,
) -> Result<Message> {
    let questions = &round.plan.questions;
    if answers.len() != questions.len()
        || answers.iter().zip(questions).any(|(a, q)| *a >= q.options.len().max(2))
    {
        return fail(Code::Malformed, "the answers do not fit the questions");
    }
    if !round.plan.groups.iter().any(|g| g == group) {
        return fail(Code::Malformed, "unknown group");
    }
    let sender = Id(key.verifying_key().to_bytes());
    let receiver = round.keys.shared_key();
    let range = bit();
    let encrypted = questions.iter().zip(answers).enumerate().map(|(q, (question, &answer))| {
        let base = transcript(round, sender, group, q);
        let choice = !question.options.is_empty();
        let mut secret: Option<SecretKey<Ristretto>> = None;
        let slots: Vec<_> = (0..question.slots())
            .map(|s| {
                let value = u64::from(if choice { s == answer } else { answer == 1 });
                // The sum proof needs the randomness of each ciphertext, which the library does
                // not hand out. Drawing it twice from the same seed gives the same value.
                let mut seed = Zeroizing::new([0; 32]);
                rng.fill_bytes(&mut *seed);
                let sealed =
                    CiphertextWithValue::new(value, receiver, &mut ChaCha20Rng::from_seed(*seed));
                if choice {
                    let r = SecretKey::generate(&mut ChaCha20Rng::from_seed(*seed));
                    secret = Some(match secret.take() {
                        Some(sum) => sum + r,
                        None => r,
                    });
                }
                let proof = RangeProof::from_ciphertext(
                    receiver,
                    &range,
                    &sealed,
                    &mut slot_transcript(&base, s),
                    rng,
                );
                Slot { value: sealed.into(), proof }
            })
            .collect();
        let sum = secret.map(|secret| {
            let powers = one(&slots);
            LogEqualityProof::new(receiver, &secret, powers, &mut sum_transcript(&base), rng)
        });
        Encrypted { slots, sum }
    });
    let body = Upload { round: round.id, group: group.into(), answers: encrypted.collect() };
    // Guards against a library that draws its randomness in another way, and against bit flips.
    body.check(round, sender)?;
    Ok(Message::sign(key, &body))
}

/// The two elements that share a discrete logarithm if the values add up to 1.
fn one(slots: &[Slot]) -> (<Ristretto as ElementOps>::Element, <Ristretto as ElementOps>::Element) {
    let sum = slots.iter().fold(Ciphertext::zero(), |sum, s| sum + s.value);
    (*sum.random_element(), *sum.blinded_element() - Ristretto::generator())
}

impl Upload {
    /// Check the proofs. The sender is the key that signed the message.
    pub fn check(&self, round: &Round, sender: Id) -> Result<()> {
        let questions = &round.plan.questions;
        if self.round != round.id {
            return fail(Code::WrongRound, "upload: belongs to another round");
        }
        if self.answers.len() != questions.len()
            || self
                .answers
                .iter()
                .zip(questions)
                .any(|(a, q)| a.slots.len() != q.slots() || a.sum.is_some() == q.options.is_empty())
        {
            return fail(Code::Malformed, "upload: does not fit the questions");
        }
        let receiver = round.keys.shared_key();
        let range = bit();
        for (q, answer) in self.answers.iter().enumerate() {
            let base = transcript(round, sender, &self.group, q);
            for (s, slot) in answer.slots.iter().enumerate() {
                let valid =
                    slot.proof.verify(receiver, &range, slot.value, &mut slot_transcript(&base, s));
                if valid.is_err() {
                    return fail(
                        Code::Proof,
                        format!("upload: question {}, value {}", q + 1, s + 1),
                    );
                }
            }
            if let Some(sum) = &answer.sum {
                if sum.verify(receiver, one(&answer.slots), &mut sum_transcript(&base)).is_err() {
                    return fail(
                        Code::Proof,
                        format!("upload: question {}, not one option", q + 1),
                    );
                }
            }
        }
        Ok(())
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &Ciphertext<Ristretto>> {
        self.answers.iter().flat_map(|a| a.slots.iter().map(|s| &s.value))
    }
}
