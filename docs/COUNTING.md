# Encrypted counting: from prototype to component

[`prototypes/peer-benchmark`](../prototypes/peer-benchmark/) counts yes/no answers that nobody can
read. This page says what it needs to become a component that other software can build on, in which
order, and when each step is done. Nothing here is finished unless it says so.

## What belongs in this repository

Everything a participant or a key holder has to trust is public and can be checked:

- encrypting, proving and signing an answer
- creating and using the key parts
- checking uploads, adding them up, checking a published result
- the message format and the list of known limits

Hosting, accounts, invitations, texts, design and reports do not belong here. An application that
uses this component never needs to see an answer or a key part, so nobody has to trust it for that.

It stays separate from the study backend. That one uses CKKS and one key per study creator, this
one uses ElGamal with three key holders. They share neither keys nor code.

## Measured

December 2026, one CPU core, sending and storing not included:

| Step                                     | Native | Chrome (WebAssembly) | Size   |
| ---------------------------------------- | ------ | -------------------- | ------ |
| Encrypt and prove 10 yes/no answers      | 1.8 ms | 5.0 ms               | 2.3 kB |
| Check them                               | 1.4 ms | 3.4 ms               |        |
| Encrypt and prove 20 yes/no answers      | 3.5 ms | 9.3 ms               | 4.6 kB |
| Encrypt and prove one choice out of five | 0.9 ms | 2.5 ms               | 1.3 kB |

The WebAssembly file of this test is 199 kB, 89 kB compressed. 10,000 uploads with ten answers are
checked in about 14 seconds. Speed is not the problem, the steps below are.

## Steps

### 1. Library

Move the protocol to `counting/` as a crate without input and output.

- Question types: yes/no, and one choice out of several. The second covers scales and number
  ranges ("1 to 9, 10 to 49, ...") and is already in `elastic-elgamal`.
- Every step of the key creation is a message with a check, not one function that plays all roles.
- Errors have codes, so that an application can show its own texts.

Done when the prototype runs on the library and its tests still pass.

### 2. Message format

Today signatures cover the JSON that Rust happens to write. Define the signed bytes field by field,
give every message a version and a purpose, and publish test vectors.

Done when a second, independent reader in another language checks the test vectors.

### 3. Browser package

A WebAssembly package with types for TypeScript: make an upload, check an upload, check a result.
It uses the random numbers of the browser. The same package runs in Node.js.

Done when an upload made in Chrome, Firefox and Safari is accepted by the library.

A limit that stays: a web page is delivered by a server, and a dishonest server could deliver
changed code. Help against it: reproducible builds, a published hash for each version, and an
offline way to make an upload. It must be named wherever the method is explained.

### 4. Key holder tool

A program that a key holder runs on its own machine, never with the operator.

- Exchanges messages through any server; secret shares are encrypted between two key holders.
- Keeps its part encrypted on disk, with a backup that the key holder controls.
- Shows in plain words what it is asked to decrypt: which round, how many participants per group.
- All key holders confirm the same list of valid uploads first, so that one bad upload does not
  stop a round and nobody is shown a different list.
- Helps once per round, then deletes its part and says so.

Done when three machines finish a round, also if one of them is switched off.

### 5. Checking by anyone

- Each participant gets a receipt and can check that its upload is in the list that was counted.
- A result comes with its proofs. A command checks it without the server and without a key.

Note the conflict: the proofs contain the exact counts. Whoever may check the proofs learns them,
while the public sees rounded shares. The application has to decide who gets the file.

### 6. Taking part without a name

For firms the list of participants may be visible. For people it must not be, and still nobody may
take part twice. Blind signatures ([RFC 9474](https://www.rfc-editor.org/rfc/rfc9474)) solve this:
the organiser signs one token per member without seeing it, and nobody can link the token to the
member later. The network address and the time of an upload can still give a person away, and need
their own answer.

Done when the organiser, the server and one key holder together cannot tell who sent an upload.

### 7. Rules for groups and rounds

- One division into groups per round. Two divisions of the same people can be subtracted.
- A key holder refuses a new round if too few participants changed since the last one.
- Groups too small to show are named as such, never merged silently.

Done when the rules are written down with their reasons and a key holder enforces them.

### 8. Review

An independent cryptographer checks the protocol, its use of `elastic-elgamal`, and that library
itself. **No real answers before this is done and its findings are fixed.**

### 9. Releases

Versions with signed files, a reproducible WebAssembly build, published hashes and a changelog.
Applications use a fixed version, not a branch.

## Order

Steps 1 to 4 are needed for a trial run with invented answers. Steps 5, 7, 8 and 9 are needed before
real answers of firms. Step 6 is needed before real answers of people.

## Later

- **Quantum computers.** Stored uploads could be read one day. Until a lattice-based scheme with
  equally simple proofs exists, uploads are deleted after the count.
- **Averages and sums of exact numbers.** Possible with range proofs. One large firm can dominate a
  sum, so this needs its own rules first.
