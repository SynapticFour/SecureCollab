// SPDX-License-Identifier: Apache-2.0
//! Command line for everybody who takes part in a round.
//!
//! Messages are files in a folder, the board. How the folder gets from one machine to the next
//! does not matter: every message is signed, and secret shares are encrypted.

mod store;

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use clap::{Args, Parser, Subcommand};
use encrypted_counting::{
    count::Kind,
    plan::{Plan, NEEDED},
    rules::Past,
    *,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use store::{write_whole, Store};
use zeroize::Zeroizing;

pub type Res<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const WARNING: &str = "Not reviewed by an independent cryptographer. Do not use with real answers.";

#[derive(Parser)]
#[command(version, about, after_help = WARNING)]
struct Cli {
    #[command(subcommand)]
    role: Role,
}

#[derive(Subcommand)]
enum Role {
    /// Hold one of three key parts
    #[command(subcommand)]
    Holder(Holder),
    /// Write the plan and close the round
    #[command(subcommand)]
    Organiser(Organiser),
    /// Give answers without a browser
    #[command(subcommand)]
    Answer(AnswerCommand),
    /// Check a round from the first message to the last, without any secret
    Check {
        #[command(flatten)]
        board: BoardArgs,
        /// Print the result as JSON, with the exact counts
        #[arg(long)]
        exact_json: bool,
    },
}

#[derive(Args)]
struct Own {
    /// Folder for the own encrypted file
    #[arg(long)]
    data: PathBuf,
    /// Read the passphrase from the first line of this file instead of asking
    #[arg(long)]
    passphrase_file: Option<PathBuf>,
}

#[derive(Args)]
struct BoardArgs {
    /// Folder with the messages of the round
    #[arg(long)]
    board: PathBuf,
    /// Pick a plan if the folder has several
    #[arg(long, allow_hyphen_values = true)]
    plan: Option<String>,
}

#[derive(Subcommand)]
enum Holder {
    /// Create the long-term keys and write the public card
    Init {
        #[command(flatten)]
        own: Own,
        #[arg(long)]
        name: String,
        /// Where to write the card for the organiser
        #[arg(long)]
        card: PathBuf,
    },
    /// Read a plan and agree to hold a part of its key
    Join {
        #[command(flatten)]
        own: Own,
        #[command(flatten)]
        board: BoardArgs,
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
    /// Go on with the key as far as possible now, and show what is next
    Step {
        #[command(flatten)]
        own: Own,
        #[command(flatten)]
        board: BoardArgs,
    },
    /// Check the uploads after the organiser has closed the round, and confirm the list, once
    Confirm {
        #[command(flatten)]
        own: Own,
        #[command(flatten)]
        board: BoardArgs,
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
    /// Help to open the sums, once. Deletes the key part
    Open {
        #[command(flatten)]
        own: Own,
        #[command(flatten)]
        board: BoardArgs,
        /// Name of a key holder that cannot be reached any more. Call it and the other one first
        #[arg(long)]
        without: Option<String>,
        /// Do not ask
        #[arg(long)]
        yes: bool,
    },
    /// List the rounds
    Status {
        #[command(flatten)]
        own: Own,
    },
}

#[derive(Subcommand)]
enum Organiser {
    /// Create the key of the organiser
    Init {
        #[command(flatten)]
        own: Own,
    },
    /// Sign a plan: a draft (JSON with title, questions, groups, min_group) and three cards
    Plan {
        #[command(flatten)]
        own: Own,
        #[arg(long)]
        board: PathBuf,
        #[arg(long)]
        draft: PathBuf,
        #[arg(long = "card", num_args = 3, required = true)]
        cards: Vec<PathBuf>,
    },
    /// Close the round: sign the members (JSON: name, group and key of each) and their uploads
    Close {
        #[command(flatten)]
        own: Own,
        #[command(flatten)]
        board: BoardArgs,
        #[arg(long)]
        members: PathBuf,
        /// Receipt of an upload that is not to be counted, for example replaced by a later one
        #[arg(long, allow_hyphen_values = true)]
        leave_out: Vec<String>,
    },
}

#[derive(Subcommand)]
enum AnswerCommand {
    /// Create a key and print the public one for the organiser
    Init {
        #[command(flatten)]
        own: Own,
    },
    /// Encrypt and sign. Answers are a JSON list: true or false, or the text of an option
    Send {
        #[command(flatten)]
        own: Own,
        #[command(flatten)]
        board: BoardArgs,
        #[arg(long)]
        group: String,
        #[arg(long)]
        answers: PathBuf,
    },
    /// Look up whether the key holders have counted an upload
    Receipt {
        #[command(flatten)]
        board: BoardArgs,
        // Ids are base64url and may begin with "-".
        #[arg(allow_hyphen_values = true)]
        receipt: String,
    },
}

/// What a key holder keeps.
#[derive(Serialize, Deserialize)]
struct HolderFile {
    identity: Identity,
    rounds: BTreeMap<String, HolderRound>,
    past: Vec<Past>,
}

#[derive(Serialize, Deserialize)]
struct KeyFile {
    key: Zeroizing<[u8; 32]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    title: String,
    questions: Vec<Question>,
    groups: Vec<String>,
    min_group: usize,
}

impl Own {
    fn store(&self, role: &str, new: bool) -> Res<Store> {
        let file = self.data.join(format!("{role}.json"));
        if new && file.exists() {
            return Err(format!("{} exists already", file.display()).into());
        }
        let passphrase = match &self.passphrase_file {
            Some(file) => {
                let text = Zeroizing::new(fs::read_to_string(file)?);
                Zeroizing::new(text.lines().next().unwrap_or("").to_owned())
            }
            None => {
                let first = Zeroizing::new(rpassword::prompt_password("Passphrase: ")?);
                if new && *first != rpassword::prompt_password("Again: ")? {
                    return Err("the two do not match".into());
                }
                first
            }
        };
        if new && passphrase.chars().count() < 12 {
            return Err("the passphrase needs at least 12 characters".into());
        }
        Ok(Store::new(file, passphrase))
    }

    fn new_key(&self, role: &str) -> Res<SigningKey> {
        let store = self.store(role, true)?;
        let key = SigningKey::generate(&mut OsRng);
        store.save(&KeyFile { key: Zeroizing::new(key.to_bytes()) })?;
        Ok(key)
    }

    fn key(&self, role: &str) -> Res<SigningKey> {
        let file: KeyFile = self.store(role, false)?.load()?;
        Ok(SigningKey::from_bytes(&file.key))
    }
}

fn post(board: &Path, message: &Message) -> Res<()> {
    let kind = message.kind.rsplit('/').next().unwrap_or("message");
    let file = board.join(format!("{kind}-{}.json", message.id()));
    if !file.exists() {
        write_whole(&file, &serde_json::to_vec(message)?, false)?;
    }
    Ok(())
}

impl BoardArgs {
    fn read(&self) -> Res<Board> {
        let mut messages = vec![];
        let mut files: Vec<_> = fs::read_dir(&self.board)?.collect::<io::Result<_>>()?;
        files.sort_by_key(fs::DirEntry::path);
        for entry in files {
            let path = entry.path();
            if path.extension().is_none_or(|e| e != "json") {
                continue;
            }
            // A body of 8 MB is 11 MB as base64.
            let readable = entry.metadata()?.len() < 12_000_000;
            match fs::read(&path).ok().filter(|_| readable).map(|t| serde_json::from_slice(&t)) {
                Some(Ok(message)) => messages.push(message),
                _ => eprintln!("Ignored, not a message: {:?}", entry.file_name()),
            }
        }
        let plan = self.plan.as_deref().map(Id::parse).transpose()?;
        Ok(Board::new(messages, plan)?)
    }
}

fn agree(question: &str, yes: bool) -> Res<()> {
    if yes {
        return Ok(());
    }
    print!("{question} Type yes: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if line.trim() == "yes" {
        Ok(())
    } else {
        Err("stopped, nothing was sent".into())
    }
}

fn today() -> Res<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() / 86_400)
}

fn show_plan(message: &Message) -> Res<()> {
    let plan = Plan::open(message)?;
    println!("Round:      {}", plan.title);
    println!("Plan:       {}", message.id());
    println!("Organiser:  {}", message.key.fingerprint());
    println!("Groups:     {} (at least {} each)", plan.groups.join(" | "), plan.min_group);
    println!("Key holders, compare the numbers by phone:");
    for holder in &plan.key_holders {
        println!("  {}  {}", holder.signing_key.fingerprint(), holder.name);
    }
    println!("Questions:");
    for question in &plan.questions {
        let options = question.options.join(" | ");
        println!(
            "  {} [{}]",
            question.text,
            if options.is_empty() { "yes | no" } else { &options }
        );
    }
    Ok(())
}

/// Plain words for what is about to be opened.
fn show_tally(round: &Round, tally: &Tally) {
    for group in &round.plan.groups {
        let names = tally.present.get(group);
        let size = names.map_or(0, |n| n.len());
        let note = if size < round.plan.min_group { ", stays closed" } else { "" };
        println!("  {group}: {size}{note}");
        for name in names.into_iter().flatten() {
            println!("    {name}");
        }
    }
    for rejected in &tally.rejected {
        println!("  Not counted: {} ({})", rejected.upload, rejected.reason);
    }
}

fn holder(command: Holder) -> Res<()> {
    match command {
        Holder::Init { own, name, card } => {
            let store = own.store("holder", true)?;
            let identity = Identity::new(&name, &mut OsRng);
            let message = identity.card();
            store.save(&HolderFile { identity, rounds: BTreeMap::new(), past: vec![] })?;
            write_whole(&card, &serde_json::to_vec(&message)?, false)?;
            println!("Card written. Your number, to read out on the phone:");
            println!("{}", message.key.fingerprint());
        }
        Holder::Join { own, board, yes } => {
            let store = own.store("holder", false)?;
            let mut file: HolderFile = store.load()?;
            let plan = board.read()?.plan;
            let id = plan.id().to_string();
            if file.rounds.contains_key(&id) {
                return Err("you have joined this round already".into());
            }
            show_plan(&plan)?;
            agree("Hold a key part for this round?", yes)?;
            let round = HolderRound::join(&file.identity, &plan, &mut OsRng)?;
            file.rounds.insert(id.clone(), round);
            store.save(&file)?;
            file.rounds[&id].sent().iter().try_for_each(|m| post(&board.board, m))?;
            println!("Joined. Run step when the other two have joined.");
        }
        Holder::Step { own, board } => {
            let store = own.store("holder", false)?;
            let mut file: HolderFile = store.load()?;
            let messages = board.read()?;
            let id = messages.plan.id().to_string();
            let state = file.rounds.get_mut(&id).ok_or("you have not joined this round")?;
            if state.advance(&file.identity, messages.messages(), &mut OsRng)? {
                store.save(&file)?;
            }
            let state = &file.rounds[&id];
            // Also what is missing on the board because an earlier run was interrupted.
            state.sent().iter().try_for_each(|m| post(&board.board, m))?;
            if state.is_closed() {
                println!("Finished: you have helped, and your key part is deleted.");
            } else if !state.has_part() {
                println!("Waiting for the other key holders.");
            } else if let Some(list) = state.confirmed() {
                println!("You have confirmed the list {}. Next: open.", list.fingerprint());
            } else {
                let messages = board.read()?;
                match messages.round().and_then(|r| messages.closing(&r)) {
                    Ok(_) => println!("The organiser has closed the round. Next: confirm."),
                    Err(e) if e.code == Code::Missing => {
                        println!("Your key part is ready. Waiting: {}.", e.detail);
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Holder::Confirm { own, board, yes } => {
            let store = own.store("holder", false)?;
            let mut file: HolderFile = store.load()?;
            let messages = board.read()?;
            let id = messages.plan.id().to_string();
            let round = messages.round()?;
            let tally = messages.tally(&round)?;
            let state = file.rounds.get_mut(&id).ok_or("you have not joined this round")?;
            println!("{}: these answers would be added up.", round.plan.title);
            show_tally(&round, &tally);
            agree("Confirm this list? You cannot confirm another one later.", yes)?;
            let message = state.confirm(&file.identity, &round, &tally, &file.past, today()?)?;
            store.save(&file)?;
            post(&board.board, &message)?;
            println!("Confirmed. Number of the list: {}", tally.list().fingerprint());
        }
        Holder::Open { own, board, without, yes } => {
            let store = own.store("holder", false)?;
            let mut file: HolderFile = store.load()?;
            let messages = board.read()?;
            let id = messages.plan.id().to_string();
            let round = messages.round()?;
            let tally = messages.tally(&round)?;
            let state = file.rounds.get_mut(&id).ok_or("you have not joined this round")?;
            show_plan(&messages.plan)?;
            println!("These answers would be added up and the sums opened:");
            show_tally(&round, &tally);
            println!("Number of the list: {}", tally.list().fingerprint());
            let confirms = messages.confirms(&round);
            let confirmed = tally.confirmed_by(&round, &confirms)?;
            for (i, holder) in round.plan.key_holders.iter().enumerate() {
                let state = if confirmed.contains(&i) { "confirmed" } else { "not confirmed" };
                println!("  {state} by {}", holder.name);
            }
            let without = match without {
                None => None,
                Some(name) => {
                    let position = round.plan.key_holders.iter().position(|h| h.name == name);
                    println!("You want to go on without {name}. Before you do:");
                    println!("  Try to reach {name} on another way than through the server.");
                    println!("  Call the other key holder and compare the number of the list.");
                    Some(position.ok_or("no key holder has this name")?)
                }
            };
            agree("Help to open these sums? This works once.", yes)?;
            let (message, past) = state.contribute(
                &file.identity,
                &round,
                &tally,
                &confirms,
                without,
                &file.past,
                today()?,
                &mut OsRng,
            )?;
            file.past.push(past);
            // First forget, then send: after a crash the message is still there, the part is not.
            store.save(&file)?;
            post(&board.board, &message)?;
            println!("Sent. Your key part is deleted.");
        }
        Holder::Status { own } => {
            let file: HolderFile = own.store("holder", false)?.load()?;
            println!("{}", file.identity.card().key.fingerprint());
            for (id, state) in &file.rounds {
                let stage = match (state.has_part(), state.is_closed()) {
                    (_, true) => "finished, part deleted",
                    (true, _) => "part ready",
                    _ => "key not finished",
                };
                println!("{id}  {stage}  {}", Plan::open(state.plan())?.title);
            }
        }
    }
    Ok(())
}

fn organiser(command: Organiser) -> Res<()> {
    match command {
        Organiser::Init { own } => {
            let key = own.new_key("organiser")?;
            println!("{}", Id(key.verifying_key().to_bytes()).fingerprint());
        }
        Organiser::Plan { own, board, draft, cards } => {
            let key = own.key("organiser")?;
            let draft: Draft = serde_json::from_slice(&fs::read(draft)?)?;
            let cards = cards.iter().map(|file| -> Res<Card> {
                let message: Message = serde_json::from_slice(&fs::read(file)?)?;
                let card: Card = message.open()?;
                if card.signing_key != message.key {
                    return Err("a card is not signed by its own key".into());
                }
                Ok(card)
            });
            let mut nonce = [0; 32];
            OsRng.fill_bytes(&mut nonce);
            let plan = Plan {
                title: draft.title,
                questions: draft.questions,
                groups: draft.groups,
                min_group: draft.min_group,
                key_holders: cards.collect::<Res<_>>()?,
                nonce: Id(nonce),
            };
            plan.check()?;
            let message = Message::sign(&key, &plan);
            post(&board, &message)?;
            show_plan(&message)?;
        }
        Organiser::Close { own, board, members, leave_out } => {
            let key = own.key("organiser")?;
            let messages = board.read()?;
            let round = messages.round()?;
            let version = match messages.closing(&round) {
                Ok(message) => message.open::<Closing>()?.version + 1,
                Err(_) => 1,
            };
            let members: Vec<Member> = serde_json::from_slice(&fs::read(members)?)?;
            let mut uploads = vec![];
            for upload in messages.uploads(&round) {
                let id = upload.id();
                let Some(member) = members.iter().find(|m| m.key == upload.key) else {
                    println!("Not counted, not a member: {id}");
                    continue;
                };
                if !leave_out.contains(&id.to_string()) {
                    uploads.push((member.name.clone(), id));
                }
            }
            uploads.sort();
            uploads.dedup();
            if let Some(pair) = uploads.windows(2).find(|p| p[0].0 == p[1].0) {
                let (name, a, b) = (&pair[0].0, pair[0].1, pair[1].1);
                let text = format!("{name} has several uploads, leave out all but one:\n{a}\n{b}");
                return Err(text.into());
            }
            let (count, of) = (uploads.len(), members.len());
            let uploads = uploads.into_iter().map(|(_, id)| id).collect();
            let closing = Closing { round: round.id, version, members, uploads };
            let message = Message::sign(&key, &closing);
            Closing::open(&message, &round)?;
            post(&board.board, &message)?;
            println!("Closed with {count} uploads of {of} members, version {version}.");
        }
    }
    Ok(())
}

fn answer(command: AnswerCommand) -> Res<()> {
    match command {
        AnswerCommand::Init { own } => {
            let key = own.new_key("participant")?;
            println!("{}", Id(key.verifying_key().to_bytes()));
        }
        AnswerCommand::Send { own, board, group, answers } => {
            let key = own.key("participant")?;
            let round = board.read()?.round()?;
            let given: Vec<serde_json::Value> = serde_json::from_slice(&fs::read(answers)?)?;
            let questions = &round.plan.questions;
            if given.len() != questions.len() {
                return Err(format!("{} answers are needed", questions.len()).into());
            }
            let answers = given.iter().zip(questions).map(|(value, question)| {
                let choice = value
                    .as_str()
                    .and_then(|text| question.options.iter().position(|option| option == text));
                match (value.as_bool(), question.options.is_empty()) {
                    (Some(yes), true) => Ok(usize::from(yes)),
                    (None, false) => choice.ok_or(format!("{}: unknown option", question.text)),
                    _ => Err(format!("{}: wrong kind of answer", question.text)),
                }
            });
            let answers = answers.collect::<std::result::Result<Vec<_>, _>>()?;
            let upload = make_upload(&round, &key, &group, &answers, &mut OsRng)?;
            post(&board.board, &upload)?;
            println!("Sent. Keep this receipt:\n{}", upload.id());
        }
        AnswerCommand::Receipt { board, receipt } => {
            let id = Id::parse(&receipt)?;
            let board = board.read()?;
            let round = board.round()?;
            let tally = board.tally(&round)?;
            let confirmed = tally.confirmed_by(&round, &board.confirms(&round))?;
            if let Some(rejected) = tally.rejected.iter().find(|r| r.upload == id) {
                return Err(format!("not counted: {}", rejected.reason).into());
            }
            if !tally.accepted.contains(&id) {
                return Err("this upload is not on the board".into());
            }
            for i in &confirmed {
                println!("Counted by {}", round.plan.key_holders[*i].name);
            }
            if confirmed.len() < NEEDED {
                return Err("not yet confirmed by two key holders".into());
            }
        }
    }
    Ok(())
}

fn check(board: &BoardArgs, exact_json: bool) -> Res<()> {
    let board = board.read()?;
    let outcome = board.outcome()?;
    if exact_json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
        return Ok(());
    }
    let plan = Plan::open(&board.plan)?;
    println!("{}", outcome.title);
    println!(
        "{} answers counted, {} not. Opened by {}. Every step was checked.",
        outcome.accepted,
        outcome.rejected,
        outcome.opened_by.join(" and ")
    );
    for group in &outcome.published {
        println!("\n{}", group.group);
        let Some(shares) = &group.shares else {
            println!("  too few answers");
            continue;
        };
        for (question, values) in plan.questions.iter().zip(shares) {
            println!("  {}", question.text);
            for (i, share) in values.iter().enumerate() {
                let kind = match share.kind {
                    Kind::AtMost => "at most",
                    Kind::About => "about",
                    Kind::AtLeast => "at least",
                };
                let label = question.options.get(i).map_or("yes", String::as_str);
                println!("    {kind} {} %  {label}", share.percent);
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let done = match Cli::parse().role {
        Role::Holder(command) => holder(command),
        Role::Organiser(command) => organiser(command),
        Role::Answer(command) => answer(command),
        Role::Check { board, exact_json } => check(&board, exact_json),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}
