// SPDX-License-Identifier: Apache-2.0
//! The browser side of encrypted-counting. Plain objects in, plain objects out; every function
//! takes all messages of the round and checks them again, so there is no state to get wrong.

use encrypted_counting::{self as ec, Board, Card, Closing, Id, Member, Message, Plan, Question};
use rand_core::{OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = r#"
/** A signed message, to be stored and passed on unchanged. */
export interface Message { type: string; body: string; key: string; signature: string }
export interface Question { text: string; /** Missing: yes or no. Else exactly one of these. */ options?: string[] }
export interface Draft { title: string; questions: Question[]; groups: string[]; min_group: number }
export interface Member { name: string; group: string; key: string }
export interface KeyHolder { name: string; /** To compare by phone. */ fingerprint: string }
export interface RoundInfo {
  round: string; plan: string; title: string; organiser: string;
  questions: Question[]; groups: string[]; min_group: number; key_holders: KeyHolder[];
}
/** Yes or no as boolean, "one of several" as the text of the option. */
export type Answer = boolean | string;
export interface Uploads {
  list: string; accepted: string[]; rejected: { upload: string; reason: string }[];
  groups: { group: string; names: string[] }[]; confirmed_by: string[];
}
export interface Share { kind: "at_most" | "about" | "at_least"; percent: number }
export interface Outcome {
  round: string; title: string; list: string; accepted: number; rejected: number; opened_by: string[];
  /** Exact counts. Not for publication. */
  exact: { group: string; size: number; counts: number[][] | null }[];
  published: { group: string; shares: Share[][] | null }[];
}
/** Thrown by every function: an Error with a code such as "proof" or "missing". */
export interface CountingError extends Error { code: string }
"#;

type Js<T> = Result<T, JsValue>;

fn error(code: &str, detail: &str) -> JsValue {
    let error = js_sys::Error::new(detail);
    let _ = js_sys::Reflect::set(&error, &"code".into(), &code.into());
    error.into()
}

fn refused(e: ec::Error) -> JsValue {
    error(e.code.as_str(), &e.detail)
}

fn read<T: DeserializeOwned>(value: JsValue) -> Js<T> {
    serde_wasm_bindgen::from_value(value).map_err(|e| error("malformed", &e.to_string()))
}

fn write<T: Serialize>(value: &T) -> Js<JsValue> {
    value
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|e| error("malformed", &e.to_string()))
}

fn signing_key(secret: &str) -> Js<ec::SigningKey> {
    Ok(ec::SigningKey::from_bytes(&Id::parse(secret).map_err(refused)?.0))
}

/// `messages` may hold several rounds; the plan's id picks one.
fn board(messages: JsValue, plan: Option<String>) -> Js<Board> {
    let plan = plan.map(|p| Id::parse(&p)).transpose().map_err(refused)?;
    Board::new(read(messages)?, plan).map_err(refused)
}

#[derive(Serialize)]
struct NewKey {
    secret: String,
    key: Id,
}

/// A new signing key for a participant or an organiser. Keep `secret` on the device.
#[wasm_bindgen(js_name = newKey, unchecked_return_type = "{ secret: string; key: string }")]
pub fn new_key() -> Js<JsValue> {
    let key = ec::SigningKey::generate(&mut OsRng);
    write(&NewKey {
        secret: Id(key.to_bytes()).to_string(),
        key: Id(key.verifying_key().to_bytes()),
    })
}

/// Short form of a public key that two people can compare by phone.
#[wasm_bindgen]
pub fn fingerprint(key: &str) -> Js<String> {
    Ok(Id::parse(key).map_err(refused)?.fingerprint())
}

/// The id of a message. For an upload this is the receipt.
#[wasm_bindgen(js_name = messageId)]
pub fn message_id(
    #[wasm_bindgen(unchecked_param_type = "Message")] message: JsValue,
) -> Js<String> {
    Ok(read::<Message>(message)?.id().to_string())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    title: String,
    questions: Vec<Question>,
    groups: Vec<String>,
    min_group: usize,
}

/// Organiser: turn a draft and the cards of three key holders into a signed plan.
#[wasm_bindgen(js_name = signPlan, unchecked_return_type = "Message")]
pub fn sign_plan(
    #[wasm_bindgen(unchecked_param_type = "Draft")] draft: JsValue,
    #[wasm_bindgen(unchecked_param_type = "Message[]")] cards: JsValue,
    secret: &str,
) -> Js<JsValue> {
    let draft: Draft = read(draft)?;
    let mut key_holders = vec![];
    for message in read::<Vec<Message>>(cards)? {
        let card: Card = message.open().map_err(refused)?;
        if card.signing_key != message.key {
            return Err(error("signature", "a card is not signed by its own key"));
        }
        key_holders.push(card);
    }
    let mut nonce = [0; 32];
    OsRng.fill_bytes(&mut nonce);
    let Draft { title, questions, groups, min_group } = draft;
    let plan = Plan { title, questions, groups, min_group, key_holders, nonce: Id(nonce) };
    plan.check().map_err(refused)?;
    write(&Message::sign(&signing_key(secret)?, &plan))
}

#[derive(Serialize)]
struct KeyHolder {
    name: String,
    fingerprint: String,
}

#[derive(Serialize)]
struct RoundInfo {
    round: Id,
    plan: Id,
    title: String,
    organiser: String,
    questions: Vec<Question>,
    groups: Vec<String>,
    min_group: usize,
    key_holders: Vec<KeyHolder>,
}

/// Check the plan and the joint key. Fails with "missing" until all key holders are ready.
#[wasm_bindgen(js_name = readRound, unchecked_return_type = "RoundInfo")]
pub fn read_round(
    #[wasm_bindgen(unchecked_param_type = "Message[]")] messages: JsValue,
    plan: Option<String>,
) -> Js<JsValue> {
    let board = board(messages, plan)?;
    let round = board.round().map_err(refused)?;
    let key_holders = round
        .plan
        .key_holders
        .iter()
        .map(|h| KeyHolder { name: h.name.clone(), fingerprint: h.signing_key.fingerprint() });
    write(&RoundInfo {
        round: round.id,
        plan: board.plan.id(),
        title: round.plan.title.clone(),
        organiser: round.organiser.fingerprint(),
        questions: round.plan.questions.clone(),
        groups: round.plan.groups.clone(),
        min_group: round.plan.min_group,
        key_holders: key_holders.collect(),
    })
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Answer {
    Yes(bool),
    Option(String),
}

#[derive(Serialize)]
struct Sent {
    message: Message,
    receipt: Id,
}

/// Participant: encrypt, prove and sign. The answers never leave this function.
#[wasm_bindgen(js_name = makeUpload, unchecked_return_type = "{ message: Message; receipt: string }")]
pub fn make_upload(
    #[wasm_bindgen(unchecked_param_type = "Message[]")] messages: JsValue,
    secret: &str,
    group: &str,
    #[wasm_bindgen(unchecked_param_type = "Answer[]")] answers: JsValue,
    plan: Option<String>,
) -> Js<JsValue> {
    let round = board(messages, plan)?.round().map_err(refused)?;
    let given: Vec<Answer> = read(answers)?;
    let mut chosen = vec![];
    for (i, question) in round.plan.questions.iter().enumerate() {
        let answer = match given.get(i) {
            Some(Answer::Yes(yes)) if question.options.is_empty() => Some(usize::from(*yes)),
            Some(Answer::Option(text)) => question.options.iter().position(|o| o == text),
            _ => None,
        };
        chosen.push(answer.ok_or_else(|| {
            error("malformed", &format!("answer {} is missing or does not fit", i + 1))
        })?);
    }
    if given.len() != chosen.len() {
        return Err(error("malformed", "more answers than questions"));
    }
    let message = ec::make_upload(&round, &signing_key(secret)?, group, &chosen, &mut OsRng)
        .map_err(refused)?;
    write(&Sent { receipt: message.id(), message })
}

/// Server: check one upload when it arrives. Throws if it is not in order. Whether the sender is
/// a member is only known with the closing.
#[wasm_bindgen(js_name = checkUpload)]
pub fn check_upload(
    #[wasm_bindgen(unchecked_param_type = "Message[]")] messages: JsValue,
    #[wasm_bindgen(unchecked_param_type = "Message")] upload: JsValue,
    plan: Option<String>,
) -> Js<()> {
    let round = board(messages, plan)?.round().map_err(refused)?;
    let message: Message = read(upload)?;
    let upload: ec::Upload = message.open().map_err(refused)?;
    upload.check(&round, message.key).map_err(refused)
}

/// Organiser: close the round. Names who may take part and the receipts of the uploads that are
/// to be counted, one per member. Check each with `checkUpload` before. Key holders confirm only
/// one closing, so it cannot be changed later.
#[wasm_bindgen(js_name = signClosing, unchecked_return_type = "Message")]
pub fn sign_closing(
    #[wasm_bindgen(unchecked_param_type = "Message[]")] messages: JsValue,
    secret: &str,
    #[wasm_bindgen(unchecked_param_type = "Member[]")] members: JsValue,
    #[wasm_bindgen(unchecked_param_type = "string[]")] uploads: JsValue,
    plan: Option<String>,
) -> Js<JsValue> {
    let board = board(messages, plan)?;
    let round = board.round().map_err(refused)?;
    let version = match board.closing(&round).and_then(|m| m.open::<Closing>()) {
        Ok(earlier) => earlier.version + 1,
        Err(_) => 1,
    };
    let members: Vec<Member> = read(members)?;
    let uploads: Vec<Id> = read(uploads)?;
    let closing = Closing { round: round.id, version, members, uploads };
    let message = Message::sign(&signing_key(secret)?, &closing);
    Closing::open(&message, &round).map_err(refused)?;
    write(&message)
}

#[derive(Serialize)]
struct Names {
    group: String,
    names: Vec<String>,
}

#[derive(Serialize)]
struct Uploads {
    list: Id,
    accepted: Vec<Id>,
    rejected: Vec<ec::count::Rejected>,
    groups: Vec<Names>,
    confirmed_by: Vec<String>,
}

/// After the closing, check all uploads: which count, who has taken part, and which key holders confirmed exactly
/// this list. A participant looks for its receipt in `accepted`.
#[wasm_bindgen(js_name = readUploads, unchecked_return_type = "Uploads")]
pub fn read_uploads(
    #[wasm_bindgen(unchecked_param_type = "Message[]")] messages: JsValue,
    plan: Option<String>,
) -> Js<JsValue> {
    let board = board(messages, plan)?;
    let round = board.round().map_err(refused)?;
    let tally = board.tally(&round).map_err(refused)?;
    let confirmed = tally.confirmed_by(&round, &board.confirms(&round)).map_err(refused)?;
    let names = |g: &String| tally.present.get(g).into_iter().flatten().cloned().collect();
    let groups = round.plan.groups.iter().map(|g| Names { group: g.clone(), names: names(g) });
    write(&Uploads {
        list: tally.list(),
        accepted: tally.accepted.clone(),
        rejected: tally.rejected.clone(),
        groups: groups.collect(),
        confirmed_by: confirmed
            .into_iter()
            .map(|i| round.plan.key_holders[i].name.clone())
            .collect(),
    })
}

/// Check the whole round and open the result. Needs the help of two key holders, no secret.
#[wasm_bindgen(js_name = readOutcome, unchecked_return_type = "Outcome")]
pub fn read_outcome(
    #[wasm_bindgen(unchecked_param_type = "Message[]")] messages: JsValue,
    plan: Option<String>,
) -> Js<JsValue> {
    write(&board(messages, plan)?.outcome().map_err(refused)?)
}
