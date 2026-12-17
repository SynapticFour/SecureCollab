// SPDX-License-Identifier: Apache-2.0
//! Run one comparison per topic with invented participants and write the page.
//!
//!     cargo run --release -- page.html topics/*.json

use std::{env, error::Error, fs, time::Instant};

use peer_benchmark::{
    create_round, publish, KeyHolder, Members, Participant, Round, Server, Upload,
};
use rand::{rngs::StdRng, Rng, SeedableRng};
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
    questions: Vec<Question>,
}

#[derive(Serialize, Deserialize)]
struct Group {
    name: String,
    size: usize,
}

#[derive(Serialize, Deserialize)]
struct Question {
    text: String,
    /// Share of the invented participants that say yes.
    yes: f64,
    /// Answer that the page starts with for its reader.
    own: bool,
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let (page, files): (_, Vec<_>) = (args.next().ok_or("usage: PAGE TOPIC..")?, args.collect());
    let results = files
        .iter()
        .map(|f| run(f))
        .collect::<Result<Vec<_>, _>>()?;
    // "<" is escaped so that no text can end the script element.
    let data = serde_json::to_string(&results)?.replace('<', "\\u003c");
    fs::write(
        &page,
        include_str!("../page.template.html").replace("/*DATA*/null", &data),
    )?;
    println!("Page written: {page}");
    Ok(())
}

fn run(file: &str) -> Result<Value, Box<dyn Error>> {
    let topic: Topic = serde_json::from_str(&fs::read_to_string(file)?)?;
    println!("{}", topic.name);
    let mut rng = StdRng::seed_from_u64(7);
    let mut people = vec![];
    for (g, group) in topic.groups.iter().enumerate() {
        for i in 0..group.size {
            let letter = char::from(b'A' + u8::try_from(i)?);
            people.push(Participant::new(
                &format!("{} {}{letter}", topic.one, g + 1),
                &group.name,
            ));
        }
    }
    let members: Members = people
        .iter()
        .map(|p| (p.name.clone(), (p.group.clone(), p.identity())))
        .collect();
    let questions = topic.questions.iter().map(|q| q.text.clone()).collect();
    let holders = [0, 1, 2].map(|i| topic.holders[i].as_str());

    let start = Instant::now();
    let (round, mut holders) =
        create_round(&topic.name, questions, topic.min_group, holders, &members)
            .map_err(|e| e.0)?;
    let mut server = Server::new(round.clone(), members);
    let mut plain = vec![];
    for person in &people {
        let answers: Vec<_> = topic
            .questions
            .iter()
            .map(|q| rng.gen_bool(q.yes))
            .collect();
        // Through text and back, as it would travel.
        let sent = serde_json::to_string(&person.upload(&round, &answers))?;
        server.uploads.push(serde_json::from_str(&sent)?);
        plain.push((person.group.clone(), answers));
    }
    let bytes = serde_json::to_vec(&server.uploads[0])?.len();

    let last = server.uploads.len() - 1;
    let mut copied = server.uploads.clone();
    copied[last] = people[last].sign(&round, copied[0].answers.clone());
    try_attack(
        &mut holders[0],
        &round,
        "one participant",
        &server.uploads[..1],
    )?;
    try_attack(
        &mut holders[0],
        &round,
        "small group",
        &server.uploads[last..],
    )?;
    try_attack(&mut holders[0], &round, "copied answers", &copied)?;

    // The third key holder is not needed.
    let given: Vec<_> = holders[..2]
        .iter_mut()
        .map(|h| h.help_decrypt(&round, &server.uploads))
        .collect::<Result<_, _>>()
        .map_err(|e| e.0)?;
    let counts = server.count(&given).map_err(|e| e.0)?;
    let seconds = start.elapsed().as_secs_f64();
    try_attack(&mut holders[0], &round, "second time", &server.uploads)?;

    let mut groups = vec![];
    for group in &topic.groups {
        let count = counts.get(&group.name).map(|(_, c)| c);
        if let Some(count) = count {
            let expected: Vec<_> = (0..topic.questions.len())
                .map(|q| {
                    plain
                        .iter()
                        .filter(|(g, a)| *g == group.name && a[q])
                        .count()
                })
                .collect();
            if *count != expected {
                return Err(format!("{}: the count is wrong", group.name).into());
            }
        }
        let shares = count.map(|c| {
            c.iter()
                .map(|&n| publish(n, group.size))
                .collect::<Vec<_>>()
        });
        groups.push(json!({ "name": group.name, "size": group.size, "shares": shares }));
    }
    println!(
        "  {} uploads of {:.1} kB, {} of {} groups published, counts are right, {seconds:.2} s",
        people.len(),
        bytes as f64 / 1e3,
        counts.len(),
        topic.groups.len(),
    );

    let seen = |u: &Upload| -> Result<Value, Box<dyn Error>> {
        Ok(
            json!({ "name": u.name, "cipher": serde_json::to_value(u.answers.choices_unchecked())?[0] }),
        )
    };
    let uploads = server
        .uploads
        .iter()
        .take(6)
        .map(seen)
        .collect::<Result<Vec<_>, _>>()?;
    let mut data = serde_json::to_value(&topic)?;
    data["groups"] = json!(groups);
    data["uploads"] = json!(uploads);
    data["kilobytes"] = json!((bytes as f64 / 1e3).round());
    Ok(data)
}

fn try_attack(
    holder: &mut KeyHolder,
    round: &Round,
    label: &str,
    uploads: &[Upload],
) -> Result<(), String> {
    match holder.help_decrypt(round, uploads) {
        Ok(_) => Err(format!("{label}: was not refused")),
        Err(why) => {
            println!("  refused, {label}: {}", why.0);
            Ok(())
        }
    }
}
