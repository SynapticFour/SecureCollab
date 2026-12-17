# Comparison without insight (prototype)

Some questions only get honest answers if nobody can read them: which security measures does a
firm lack, who pastes company code into a private AI account. This prototype counts yes/no answers
while they stay encrypted, and shows each participant how it compares with its group.

**It is a basis for conversation, not a product.** All participants and answers are invented, the
cryptography is real. Do not use it with real answers; see [docs/COUNTING.md](../../docs/COUNTING.md).

```bash
cargo run --release -- page.html topics/*.json   # runs the protocol, writes the page (in German)
```

A topic is one file in `topics/`: texts, groups, questions, smallest group size (never below 5).

The method is in [`counting/`](../../counting/): the library that this runs on, and what it promises
and does not promise ([PROTOCOL.md](../../counting/PROTOCOL.md)). The run also tries what a curious
operator would try, and stops if anything of it works.

All parties run in one process here, but each key holder only sees signed messages.
