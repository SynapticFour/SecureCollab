# Encrypted counting

Some questions only get honest answers if nobody can read them. This component counts answers that
stay encrypted. Three independent key holders share one key; any two of them open only the sums of
groups that are large enough, once.

**Not reviewed by an independent cryptographer. Do not use it with real answers.** What it promises,
what it does not, and how it works is in [PROTOCOL.md](PROTOCOL.md).

| Folder     | What it is                                                                         |
| ---------- | ---------------------------------------------------------------------------------- |
| `core/`    | Rust library: messages, key creation, proofs, counting, rules. No input and output |
| `cli/`     | `counting`: the program for key holders, organisers, offline answers and checking  |
| `wasm/`    | The same for browsers and Node.js, with types for TypeScript                       |
| `vectors/` | A stored round, and a second reader of the message format without any package      |

## Who does what

| Role        | Has                          | Does                                                        |
| ----------- | ---------------------------- | ----------------------------------------------------------- |
| Organiser   | a signing key                | writes the plan, closes the round                           |
| Key holder  | one of three key parts       | checks all uploads, confirms one list, helps once           |
| Participant | a signing key for this round | encrypts in the browser, keeps a receipt                    |
| Server      | nothing secret               | stores signed messages and passes them on                   |
| Anybody     | the messages                 | checks the round from the first message to the last         |

All messages of a round together are the board. In the program it is a folder of files. How it gets
from one machine to the next does not matter: messages are signed, and the secret shares between
key holders are encrypted.

## Try a round

```bash
cargo build --release && export PATH=$PWD/target/release:$PATH && mkdir /tmp/try && cd /tmp/try

# Three key holders, normally on three machines. Each passphrase is asked for.
for n in association auditor lawyer; do
  counting holder init --data $n --name $n --card $n.card
done

# The organiser writes a plan.
echo '{"title":"Trial","groups":["small"],"min_group":5,
  "questions":[{"text":"Offline backup?"},{"text":"Staff?","options":["few","many"]}]}' > draft.json
counting organiser init --data organiser
counting organiser plan --data organiser --board board --draft draft.json \
  --card association.card auditor.card lawyer.card

# Each key holder reads the plan and agrees, then runs step until the key is ready.
counting holder join --data association --board board
counting holder step --data association --board board

# Five or more participants, in a browser or like this. init prints the key for the organiser.
counting answer init --data firm1
echo '[true, "few"]' > answers.json
counting answer send --data firm1 --board board --group small --answers answers.json

# The organiser names who may take part: [{"name":"Firm 1","group":"small","key":"..."}, ...]
# This closes the round: the uploads on the board are the ones that count.
counting organiser close --data organiser --board board --members members.json

# All three check and confirm, then two of them help. The program shows who and how many, and asks.
counting holder confirm --data association --board board
counting holder open --data association --board board

# Anybody
counting check --board board
```

`--passphrase-file` replaces the question for automatic runs.

If a key holder cannot be reached any more, the two others can go on with `open --without NAME`. They
must call each other first and compare the number of the list. [PROTOCOL.md](PROTOCOL.md) says why.

## For applications

- A server can run the Node.js package; it needs no Rust. See [wasm/README.md](wasm/README.md).
- Store messages unchanged. Check uploads on arrival with `checkUpload`.
- Show the fingerprints of the key holders to participants, and publish them where the server
  cannot change them.
- Publish rounded shares. The exact counts are visible to whoever has the whole board.
- Do not log answers, and keep analytics away from the page that asks for them.

## Build and test

```bash
cargo test                                  # attacks, damaged messages, a round with real programs
node vectors/check.mjs                      # second reader of the format
cargo install wasm-bindgen-cli --version 0.2.130 --locked
./wasm/build.sh                             # prints the hashes; the same sources give the same bytes
cargo build --release -p counting
cd wasm/test && npm ci && npx playwright install && npm run types && npm run round chromium firefox webkit
```
