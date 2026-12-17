# Comparison without insight (prototype)

Some questions only get honest answers if nobody can read them: which security measures does a
firm lack, who pastes company code into a private AI account. This prototype counts yes/no answers
while they stay encrypted, and shows each participant how it compares with its group.

**It is a basis for conversation, not a product.** All participants and answers are invented, the
cryptography is real. Do not use it with real answers; see "What is missing".

```bash
cargo run --release -- page.html topics/*.json   # runs the protocol, writes the page (in German)
cargo test
```

A topic is one file in `topics/`: texts, groups, questions, smallest group size (never below 5).

## How it works

1. Three independent key holders create one public key together. Each gets a part of the
   decryption key, any two parts are needed. Each commits to its part first and proves that it
   knows it.
2. Each participant encrypts its answers, adds a proof that every answer is 0 or 1 and its own,
   and signs. An upload is 2 to 3 kB.
3. Each key holder checks signatures and proofs against its own list of participants, adds up the
   encrypted answers of each group itself, and helps to decrypt only the sums of groups that are
   large enough. After that it deletes its key part.
4. Every decryption step carries a proof too. Shares are published rounded, and "all" or "none"
   only as a limit.

Adding works on encrypted values because ElGamal encryption is additively homomorphic. Encrypted
elections use the same method. The building blocks are from
[elastic-elgamal](https://github.com/slowli/elastic-elgamal) (Ristretto group) and used as provided.

The first version used OpenFHE. There a participant working with the server could read another
one's answers by uploading a scaled copy. That attack, a plain copy and a disguised copy are tests
now, and all are refused.

All parties run in one process here. There is no network protocol, no storage and no login.

## What is missing

| Gap | Effect today | What would help |
|---|---|---|
| Review | Neither the library nor this protocol was checked by an independent cryptographer | Needed before any real answer is processed |
| Invented participants | Whoever controls all but a few of a group can subtract the known answers | Key holders check who takes part; larger groups |
| Several rounds | If one participant joins between two rounds, the difference says something about it | Fixed rules for when a new round may appear |
| Two key holders collude | They can decrypt single answers | Choose key holders with different interests |
| Visible data | Names, groups, and the exact sums for the server | Decide per topic; for people, names must not be visible |
| Quantum computers | Answers stored today could be decrypted later. The OpenFHE version did not have this weakness | Delete uploads after the count; a lattice-based scheme with proofs later |
| One bad upload stops a round | The server has to remove it and ask again | Let key holders agree on a list of valid uploads |
| Truth | Nobody can tell whether an answer is honest | Nothing technical |
