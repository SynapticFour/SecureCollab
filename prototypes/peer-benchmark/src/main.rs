// SPDX-License-Identifier: Apache-2.0
//! Run one comparison per topic with invented participants and write the page.
//!
//!     cargo run --release -- page.html topics/*.json

use std::{env, error::Error, fs, time::Instant};

use encrypted_counting::{
    make_upload, Board, Closing, HolderRound, Id, Identity, Member, Message, Plan, Question,
    SigningKey, Upload,
};
use rand::{rngs::OsRng, rngs::StdRng, Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Serialize, Deserialize)]
struct Topic {
    name: String,
    title: String,
    intro: String,
    group_label: String,
    one: String,
    many: String,
    style: String,
    min_group: usize,
    holders: [String; 3],
    groups: Vec<Group>,
    questions: Vec<Asked>,
}

#[derive(Serialize, Deserialize)]
struct Group {
    name: String,
    size: usize,
}

#[derive(Serialize, Deserialize)]
struct Asked {
    text: String,
    /// Share of the invented participants that say yes.
    yes: f64,
    /// Answer that the page starts with for its reader.
    own: bool,
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let (page, files): (_, Vec<_>) = (args.next().ok_or("usage: PAGE TOPIC..")?, args.collect());
    let results = files.iter().map(|f| run(f)).collect::<Result<Vec<_>, _>>()?;
    // "<" is escaped so that no text can end the script element.
    let data = serde_json::to_string(&results)?.replace('<', "\\u003c");
    fs::write(&page, include_str!("../page.template.html").replace("/*DATA*/null", &data))?;
    println!("Page written: {page}");
    Ok(())
}

struct Person {
    name: String,
    group: String,
    key: SigningKey,
}

/// As it would travel between two machines.
fn travel(message: &Message) -> Result<Message, Box<dyn Error>> {
    Ok(serde_json::from_str(&serde_json::to_string(message)?)?)
}

fn run(file: &str) -> Result<Value, Box<dyn Error>> {
    let topic: Topic = serde_json::from_str(&fs::read_to_string(file)?)?;
    println!("{}", topic.name);
    let mut rng = StdRng::seed_from_u64(7);
    let mut people = vec![];
    for (g, group) in topic.groups.iter().enumerate() {
        for i in 0..group.size {
            let letter = char::from(b'A' + u8::try_from(i)?);
            people.push(Person {
                name: format!("{} {}{letter}", topic.one, g + 1),
                group: group.name.clone(),
                key: SigningKey::generate(&mut OsRng),
            });
        }
    }
    let start = Instant::now();

    // The plan and the joint key. Each key holder only sees the messages on the board.
    let identities = [0, 1, 2].map(|i| Identity::new(&topic.holders[i], &mut OsRng));
    let organiser = SigningKey::generate(&mut OsRng);
    let question = |q: &Asked| Question { text: q.text.clone(), options: vec![] };
    let plan = Plan {
        title: topic.name.clone(),
        questions: topic.questions.iter().map(question).collect(),
        groups: topic.groups.iter().map(|g| g.name.clone()).collect(),
        min_group: topic.min_group,
        key_holders: identities.iter().map(|i| i.card().open()).collect::<Result<_, _>>()?,
        nonce: Id(rand::random()),
    };
    plan.check()?;
    let mut board = vec![Message::sign(&organiser, &plan)];
    let mut holders = vec![];
    for identity in &identities {
        holders.push(HolderRound::join(identity, &board[0], &mut OsRng)?);
    }
    while !holders.iter().all(HolderRound::has_part) {
        let sent: Vec<_> = holders.iter().flat_map(|h| h.sent().to_vec()).collect();
        for (holder, identity) in holders.iter_mut().zip(&identities) {
            holder.advance(identity, &sent, &mut OsRng)?;
        }
    }
    board.extend(holders.iter().flat_map(|h| h.sent().to_vec()));
    let round = Board::new(board.clone(), None)?.round()?;

    // Answers, and the list of members.
    let mut uploads = vec![];
    let mut plain = vec![];
    for person in &people {
        let answers: Vec<_> =
            topic.questions.iter().map(|q| usize::from(rng.gen_bool(q.yes))).collect();
        let upload = make_upload(&round, &person.key, &person.group, &answers, &mut OsRng)?;
        uploads.push(travel(&upload)?);
        plain.push((person.group.clone(), answers));
    }
    let bytes = serde_json::to_vec(&uploads[0])?.len();
    let member = |p: &Person| Member {
        name: p.name.clone(),
        group: p.group.clone(),
        key: Id(p.key.verifying_key().to_bytes()),
    };
    let members: Vec<_> = people.iter().map(member).collect();
    let close = |board: &[Message], uploads: &[Message]| {
        let members = members.clone();
        let named = uploads.iter().map(Message::id).collect();
        let closing = Closing { round: round.id, version: 1, members, uploads: named };
        [board, uploads, &[Message::sign(&organiser, &closing)]].concat()
    };

    // What the page says about a curious operator, tried with the real key holders.
    let last = uploads.len() - 1;
    for (label, wanted) in [("one participant", &uploads[..1]), ("small group", &uploads[last..])] {
        match open_sums(&mut holders, &identities, close(&board, wanted)) {
            Ok(_) => return Err(format!("{label}: was not refused").into()),
            Err(why) => println!("  refused, {label}: {why}"),
        }
    }
    let stolen = Message::sign(&people[1].key, &uploads[0].open::<Upload>()?);
    let no = vec![0; topic.questions.len()];
    let stranger = SigningKey::generate(&mut OsRng);
    let invented = make_upload(&round, &stranger, &people[0].group, &no, &mut OsRng)?;
    for (label, extra) in [("copied answers", stolen), ("invented participant", invented)] {
        // The original is left out, so that comparing uploads would not help.
        let messages = close(&board, &[&uploads[2..], std::slice::from_ref(&extra)].concat());
        let tally = Board::new(messages, None)?.tally(&round)?;
        match tally.rejected.as_slice() {
            [one] if one.upload == extra.id() => println!("  refused, {label}: {}", one.reason),
            _ => return Err(format!("{label}: was not refused").into()),
        }
    }

    // All three confirm, two help.
    board = close(&board, &uploads);
    let outcome =
        Board::new(open_sums(&mut holders, &identities, board.clone())?, None)?.outcome()?;
    let seconds = start.elapsed().as_secs_f64();
    match open_sums(&mut holders, &identities, board) {
        Ok(_) => return Err("second time: was not refused".into()),
        Err(why) => println!("  refused, second time: {why}"),
    }

    let mut groups = vec![];
    for ((group, exact), published) in
        topic.groups.iter().zip(&outcome.exact).zip(&outcome.published)
    {
        if let Some(counts) = &exact.counts {
            let expected: Vec<_> = (0..topic.questions.len())
                .map(|q| vec![plain.iter().filter(|(g, a)| *g == group.name && a[q] == 1).count()])
                .collect();
            if *counts != expected {
                return Err(format!("{}: the count is wrong", group.name).into());
            }
        }
        let shares = published.shares.as_ref().map(|s| s.iter().map(|q| q[0]).collect::<Vec<_>>());
        groups.push(json!({ "name": group.name, "size": group.size, "shares": shares }));
    }
    println!(
        "  {} uploads of {:.1} kB, {} of {} groups published, counts are right, {seconds:.2} s",
        people.len(),
        bytes as f64 / 1e3,
        outcome.published.iter().filter(|g| g.shares.is_some()).count(),
        topic.groups.len(),
    );

    let seen = |(person, upload): (&Person, &Message)| -> Result<Value, Box<dyn Error>> {
        let upload: Upload = upload.open()?;
        Ok(json!({ "name": person.name, "cipher": upload.answers[0].slots[0].value }))
    };
    let shown = people.iter().zip(&uploads).take(6).map(seen).collect::<Result<Vec<_>, _>>()?;
    let mut data = serde_json::to_value(&topic)?;
    data["groups"] = json!(groups);
    data["uploads"] = json!(shown);
    data["kilobytes"] = json!((bytes as f64 / 1e3).round());
    Ok(data)
}

/// All key holders check and confirm, the first two help. Returns all messages.
fn open_sums(
    holders: &mut [HolderRound],
    identities: &[Identity; 3],
    mut messages: Vec<Message>,
) -> Result<Vec<Message>, encrypted_counting::Error> {
    let board = Board::new(messages.clone(), None)?;
    let round = board.round()?;
    let tally = board.tally(&round)?;
    let mut confirms = vec![];
    for (holder, identity) in holders.iter_mut().zip(identities) {
        confirms.push(holder.confirm(identity, &round, &tally, &[], 0)?);
    }
    for i in 0..2 {
        let (help, _) = holders[i].contribute(
            &identities[i],
            &round,
            &tally,
            &confirms,
            None,
            &[],
            0,
            &mut OsRng,
        )?;
        messages.push(help);
    }
    messages.extend(confirms);
    Ok(messages)
}
