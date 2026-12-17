// SPDX-License-Identifier: Apache-2.0
//! A whole round with the real program: separate processes and separate folders, as if on
//! separate machines. Only the board is shared.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Place(PathBuf);

impl Place {
    fn new(name: &str) -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("board")).unwrap();
        fs::write(root.join("pass"), "correct horse battery\n").unwrap();
        fs::write(root.join("wrong"), "correct horse batterx\n").unwrap();
        Self(root)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().into()
    }

    fn run(&self, args: &str) -> Output {
        // "@x" is a path in this place.
        let args = args.split_whitespace().map(|a| match a.strip_prefix('@') {
            Some(name) => self.path(name),
            None => a.into(),
        });
        Command::new(env!("CARGO_BIN_EXE_counting")).args(args).output().unwrap()
    }

    fn ok(&self, args: &str) -> String {
        let out = self.run(args);
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(out.status.success(), "{args}\n{text}{}", String::from_utf8_lossy(&out.stderr));
        text
    }

    fn fails(&self, args: &str) -> String {
        let out = self.run(args);
        assert!(!out.status.success(), "must fail: {args}");
        String::from_utf8(out.stderr).unwrap()
    }

    fn holder(&self, name: &str, command: &str) -> String {
        self.ok(&format!("holder {command} --data @{name} --passphrase-file @pass --board @board"))
    }
}

const CLOSE: &str =
    "organiser close --data @o --passphrase-file @pass --board @board --members @members";

/// Key holders a, b and c, a plan, a key, and `firms` answers.
fn prepare(place: &Place, firms: usize) -> Vec<String> {
    for name in ["a", "b", "c"] {
        place.ok(&format!(
            "holder init --data @{name} --passphrase-file @pass --name {name} --card @{name}.card"
        ));
    }
    let draft = r#"{"title":"Try","groups":["small","large"],"min_group":5,"questions":[
        {"text":"Backup?"},{"text":"Staff?","options":["few","many"]}]}"#;
    fs::write(place.0.join("draft"), draft).unwrap();
    place.ok("organiser init --data @o --passphrase-file @pass");
    place.ok("organiser plan --data @o --passphrase-file @pass --board @board --draft @draft --card @a.card @b.card @c.card");
    for name in ["a", "b", "c"] {
        place.holder(name, "join --yes");
    }
    for _ in 0..3 {
        for name in ["a", "b", "c"] {
            place.holder(name, "step");
        }
    }
    let mut members = vec![];
    let mut receipts = vec![];
    for i in 0..firms {
        let own = format!("--data @firm{i} --passphrase-file @pass");
        let key = place.ok(&format!("answer init {own}"));
        members.push(format!(r#"{{"name":"Firm {i}","group":"small","key":"{}"}}"#, key.trim()));
        let answers = format!(r#"[{}, "{}"]"#, i < 4, if i == 0 { "few" } else { "many" });
        fs::write(place.0.join("answers"), answers).unwrap();
        let sent =
            place.ok(&format!("answer send {own} --board @board --group small --answers @answers"));
        receipts.push(sent.lines().last().unwrap().to_owned());
    }
    fs::write(place.0.join("members"), format!("[{}]", members.join(","))).unwrap();
    receipts
}

const CONFIRM: &str = "holder confirm --yes --passphrase-file @pass --board @board";
const OPEN: &str = "holder open --yes --data @a --passphrase-file @pass --board @board";

fn files(place: &Place, kind: &str) -> Vec<PathBuf> {
    let all = fs::read_dir(place.0.join("board")).unwrap().map(|f| f.unwrap().path());
    all.filter(|f| f.file_name().unwrap().to_str().unwrap().starts_with(kind)).collect()
}

fn modified(file: &Path) -> std::time::SystemTime {
    fs::metadata(file).unwrap().modified().unwrap()
}

fn board_text(board: &Path) -> String {
    fs::read_dir(board)
        .unwrap()
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn a_round_with_one_key_holder_switched_off() {
    let place = Place::new("full");
    let receipts = prepare(&place, 7);
    let last = format!("answer receipt --board @board {}", receipts[6]);
    assert!(place.fails(&last).contains("not closed the round"));

    // Firm 6 changes its mind. The organiser must say which one counts.
    fs::write(place.0.join("answers"), r#"[false, "many"]"#).unwrap();
    let again = place.ok("answer send --data @firm6 --passphrase-file @pass --board @board --group small --answers @answers");
    let again = again.lines().last().unwrap();
    assert!(place.fails(CLOSE).contains("Firm 6 has several uploads"));
    assert!(place.ok(&format!("{CLOSE} --leave-out {again}")).contains("7 uploads of 7 members"));

    assert!(place.holder("a", "step").contains("Next: confirm"));
    assert!(place.fails(OPEN).contains("you have not confirmed"));
    let shown = place.holder("a", "confirm --yes");
    assert!(shown.contains("small: 7") && shown.contains("Firm 6"), "{shown}");
    // The organiser cannot change the list any more: a stays with the first one.
    place.ok(&format!("{CLOSE} --leave-out {again} --leave-out {}", receipts[0]));
    assert!(place.fails(&format!("{CONFIRM} --data @a")).contains("confirmed another list"));
    let newest = files(&place, "closing").into_iter().max_by_key(|f| modified(f)).unwrap();
    fs::remove_file(newest).unwrap();

    // c is switched off. Without saying so, nothing is opened.
    assert!(place.fails(OPEN).contains("b has not confirmed"));
    place.holder("b", "confirm --yes");
    assert!(place.ok(&last).contains("Counted by b"));
    assert!(place.fails("check --board @board").contains("two key holders are needed"));
    assert!(place.fails(OPEN).contains("c has not confirmed"));
    assert!(place.fails(&format!("{OPEN} --without x")).contains("no key holder"));
    let shown = place.holder("a", "open --yes --without c");
    assert!(shown.contains("not confirmed by c"), "{shown}");
    assert!(place.fails(OPEN).contains("deleted"));
    place.holder("b", "open --yes --without c");

    let result = place.ok("check --board @board");
    assert!(result.contains("7 answers counted, 0 not."), "{result}");
    assert!(result.contains("about 60 %  yes"), "{result}");
    assert!(result.contains("at most 15 %  few"), "{result}");
    assert!(result.contains("at least 85 %  many"), "{result}");
    assert!(result.contains("large\n  too few answers"), "{result}");
    let exact = place.ok("check --board @board --exact-json");
    let exact: serde_json::Value = serde_json::from_str(&exact).unwrap();
    assert_eq!(exact["exact"][0]["counts"], serde_json::json!([[4], [1, 6]]));

    // Lost on the way: step sends it again, without a key part.
    files(&place, "contribution").iter().for_each(|f| fs::remove_file(f).unwrap());
    place.holder("a", "step");
    place.holder("b", "step");
    assert_eq!(files(&place, "contribution").len(), 2);
    place.ok("check --board @board");
}

#[test]
fn a_second_round_that_is_too_close_is_refused() {
    let place = Place::new("close");
    prepare(&place, 5);
    place.ok(CLOSE);
    for name in ["a", "b", "c"] {
        place.holder(name, "confirm --yes");
    }
    place.holder("a", "open --yes");

    // The same people and questions, one firm more, on a new board.
    fs::rename(place.0.join("board"), place.0.join("old")).unwrap();
    fs::create_dir(place.0.join("board")).unwrap();
    for name in ["o", "a.card", "b.card", "c.card"] {
        assert!(place.0.join(name).exists());
    }
    place.ok("organiser plan --data @o --passphrase-file @pass --board @board --draft @draft --card @a.card @b.card @c.card");
    for name in ["a", "b", "c"] {
        place.holder(name, "join --yes");
    }
    for _ in 0..3 {
        for name in ["a", "b", "c"] {
            place.holder(name, "step");
        }
    }
    let mut members: serde_json::Value =
        serde_json::from_slice(&fs::read(place.0.join("members")).unwrap()).unwrap();
    let key = place.ok("answer init --data @firm5 --passphrase-file @pass");
    let new = serde_json::json!({"name": "Firm 5", "group": "small", "key": key.trim()});
    members.as_array_mut().unwrap().push(new);
    fs::write(place.0.join("members"), members.to_string()).unwrap();
    for i in 0..6 {
        place.ok(&format!("answer send --data @firm{i} --passphrase-file @pass --board @board --group small --answers @answers"));
    }
    place.ok(CLOSE);
    // a has opened the first round, b has not.
    assert!(place.fails(&format!("{CONFIRM} --data @a")).contains("too_similar"));
    place.holder("b", "confirm --yes");
}

#[test]
fn files_and_passphrases() {
    let place = Place::new("files");
    prepare(&place, 0);
    let status = "holder status --data @a --passphrase-file";
    assert!(place.ok(&format!("{status} @pass")).contains("part ready"));
    assert!(place.fails(&format!("{status} @wrong")).contains("wrong passphrase"));
    assert!(place
        .fails("holder init --data @a --passphrase-file @pass --name a --card @x")
        .contains("exists"));
    fs::write(place.0.join("short"), "short\n").unwrap();
    assert!(place
        .fails("holder init --data @d --passphrase-file @short --name d --card @x")
        .contains("12"));

    // Nothing readable in the file, nobody else may read it.
    let file = place.0.join("a/holder.json");
    let text = fs::read_to_string(&file).unwrap();
    assert!(!text.contains("signing") && !text.contains("identity"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // One changed character is noticed.
    let at = text.find("\"content\":\"").unwrap() + 40;
    let mut bytes = text.into_bytes();
    bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
    fs::write(&file, bytes).unwrap();
    assert!(place.fails(&format!("{status} @pass")).contains("damaged"));

    // One id in 64 begins with "-". It must not be taken for an option.
    let id = format!("-{}", "A".repeat(42));
    fs::write(place.0.join("members"), "[]").unwrap();
    place.ok(&format!("{CLOSE} --leave-out {id}"));
    let unknown = place.fails(&format!("answer receipt --board @board {id}"));
    assert!(unknown.contains("not on the board"), "{unknown}");
    let other = place.fails(&format!("check --board @board --plan {id}"));
    assert!(other.contains("there is no plan"), "{other}");

    // Rubbish on the board is named and ignored.
    fs::write(place.0.join("board/zzz.json"), "{}").unwrap();
    place.holder("b", "step");
    assert!(board_text(&place.0.join("board")).contains("plan-"));
}
