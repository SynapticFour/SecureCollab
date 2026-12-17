// SPDX-License-Identifier: Apache-2.0
//! A round with invented members. Every message goes through text, as it would travel.
#![allow(dead_code)]

use encrypted_counting::{rules::Past, *};
use rand::rngs::OsRng;

pub struct Firm {
    pub name: String,
    pub group: String,
    pub key: SigningKey,
}

pub struct World {
    pub organiser: SigningKey,
    pub identities: Vec<Identity>,
    pub holders: Vec<HolderRound>,
    pub plan: Message,
    pub board: Vec<Message>,
    pub round: Round,
    pub firms: Vec<Firm>,
    pub closing: Message,
    pub uploads: Vec<Message>,
}

pub fn travel(message: &Message) -> Message {
    serde_json::from_str(&serde_json::to_string(message).unwrap()).unwrap()
}

pub fn text(s: &str) -> String {
    s.into()
}

pub fn make_plan(identities: &[Identity]) -> Plan {
    let one_of = |t: &str, o: &[&str]| Question {
        text: text(t),
        options: o.iter().map(|o| text(o)).collect(),
    };
    Plan {
        title: text("Test"),
        questions: vec![one_of("Backup?", &[]), one_of("Staff?", &["few", "some", "many"])],
        groups: vec![text("small"), text("large")],
        min_group: 5,
        key_holders: identities.iter().map(|i| i.card().open().unwrap()).collect(),
        nonce: Id(rand::random()),
    }
}

pub fn make_holders(plan: &Message, identities: &[Identity]) -> Vec<HolderRound> {
    identities.iter().map(|i| HolderRound::join(i, plan, &mut OsRng).unwrap()).collect()
}

/// Let all key holders work until nothing moves.
pub fn make_key(holders: &mut [HolderRound], identities: &[Identity]) -> Vec<Message> {
    loop {
        let board: Vec<_> = holders.iter().flat_map(|h| h.sent().iter().map(travel)).collect();
        let mut progress = false;
        for (holder, identity) in holders.iter_mut().zip(identities) {
            progress |= holder.advance(identity, &board, &mut OsRng).unwrap();
        }
        if !progress {
            return board;
        }
    }
}

pub fn ready(board: &[Message]) -> Vec<Message> {
    board.iter().filter(|m| m.kind == "counting/1/ready").cloned().collect()
}

pub fn close(
    organiser: &SigningKey,
    round: &Round,
    firms: &[Firm],
    uploads: &[Message],
) -> Message {
    let members = firms.iter().map(|f| Member {
        name: f.name.clone(),
        group: f.group.clone(),
        key: Id(f.key.verifying_key().to_bytes()),
    });
    let uploads = uploads.iter().map(Message::id).collect();
    let closing = Closing { round: round.id, version: 1, members: members.collect(), uploads };
    Message::sign(organiser, &closing)
}

/// Answers of firm `i`: yes for even ones; option 0, 1, 2, 0, ...
pub fn answers(i: usize) -> [Answer; 2] {
    [1 - i % 2, i % 3]
}

impl World {
    /// Six small firms and four large ones; four are too few.
    pub fn new() -> Self {
        let identities: Vec<_> =
            ["Association", "Auditor", "Lawyer"].map(|n| Identity::new(n, &mut OsRng)).into();
        let organiser = SigningKey::generate(&mut OsRng);
        let plan = Message::sign(&organiser, &make_plan(&identities));
        let mut holders = make_holders(&plan, &identities);
        let board = make_key(&mut holders, &identities);
        let round = Round::open(&plan, &ready(&board)).unwrap();
        let firms: Vec<_> = (0..10)
            .map(|i| Firm {
                name: format!("Firm {i}"),
                group: text(if i < 6 { "small" } else { "large" }),
                key: SigningKey::generate(&mut OsRng),
            })
            .collect();
        let uploads: Vec<_> = firms
            .iter()
            .enumerate()
            .map(|(i, f)| {
                travel(&make_upload(&round, &f.key, &f.group, &answers(i), &mut OsRng).unwrap())
            })
            .collect();
        let closing = close(&organiser, &round, &firms, &uploads);
        Self { organiser, identities, holders, plan, board, round, firms, closing, uploads }
    }

    pub fn tally(&self) -> Tally {
        Tally::new(&self.round, &self.closing, &self.uploads).unwrap()
    }

    /// The organiser closes the round with these uploads.
    pub fn tally_of(&self, uploads: &[Message]) -> Tally {
        let closing = close(&self.organiser, &self.round, &self.firms, uploads);
        Tally::new(&self.round, &closing, uploads).unwrap()
    }

    pub fn try_confirm(
        &mut self,
        holder: usize,
        tally: &Tally,
        earlier: &[Past],
        today: u64,
    ) -> Result<Message> {
        let identity = &self.identities[holder];
        self.holders[holder].confirm(identity, &self.round, tally, earlier, today)
    }

    pub fn confirm(&mut self, holder: usize, tally: &Tally) -> Message {
        travel(&self.try_confirm(holder, tally, &[], 0).unwrap())
    }

    pub fn confirm_all(&mut self, tally: &Tally) -> Vec<Message> {
        (0..3).map(|i| self.confirm(i, tally)).collect()
    }

    pub fn contribute(
        &mut self,
        holder: usize,
        tally: &Tally,
        confirms: &[Message],
        without: Option<usize>,
    ) -> Result<Message> {
        let identity = &self.identities[holder];
        let round = &self.round;
        self.holders[holder]
            .contribute(identity, round, tally, confirms, without, &[], 0, &mut OsRng)
            .map(|(message, _)| message)
    }
}

pub fn code<T>(result: Result<T>) -> Code {
    match result {
        Ok(_) => panic!("must be refused"),
        Err(e) => e.code,
    }
}
