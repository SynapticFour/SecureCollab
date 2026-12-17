// SPDX-License-Identifier: Apache-2.0
//! A round written by version 0.1 must stay readable, with the same result.

use encrypted_counting::{message::Body, Board, Code, Id, Message, Plan};
use serde_json::Value;

#[test]
fn the_stored_round_gives_the_stored_result() {
    let file: Value = serde_json::from_str(include_str!("../../vectors/round.json")).unwrap();
    let messages: Vec<Message> = serde_json::from_value(file["messages"].clone()).unwrap();
    let ids: Vec<Id> = serde_json::from_value(file["ids"].clone()).unwrap();
    assert_eq!(messages.iter().map(Message::id).collect::<Vec<_>>(), ids);

    let outcome = Board::new(messages, None).unwrap().outcome().unwrap();
    assert_eq!(serde_json::to_value(outcome).unwrap(), file["outcome"]);

    for bad in serde_json::from_value::<Vec<Message>>(file["bad_signatures"].clone()).unwrap() {
        let bad = Message { kind: Plan::TYPE.into(), ..bad };
        // The renamed one is the valid plan again once its name is put back.
        let code = bad.open::<Plan>().map(|_| ()).map_err(|e| e.code);
        assert!(code == Err(Code::Signature) || bad.id() == ids[0]);
    }
}
