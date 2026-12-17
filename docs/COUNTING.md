# Encrypted counting

[`counting/`](../counting/) counts answers that nobody can read. This page says what is there, what is
missing, and what belongs in this repository. How to use it: [counting/README.md](../counting/README.md).
What it promises and how it works: [counting/PROTOCOL.md](../counting/PROTOCOL.md).

**Not reviewed by an independent cryptographer. No real answers before that.**

## What belongs here

Everything a participant or a key holder has to trust is public and can be checked: encrypting and
proving answers, creating and using key parts, counting, the message format, the known limits.

Hosting, accounts, invitations, texts, design and reports do not belong here. An application that
uses this component never needs to see an answer or a key part, so nobody has to trust it for that.

It stays separate from the study backend. That one uses CKKS and one key per study creator, this
one uses ElGamal with three key holders. They share neither keys nor code.

## State

| Step                         | State                                                                                                    |
| ---------------------------- | -------------------------------------------------------------------------------------------------------- |
| 1. Library                   | Done: `counting/core`. Yes/no and one of several; every step is a message; errors have codes             |
| 2. Message format            | Done: version 1, a stored round, and a second reader in JavaScript. It checks no proofs                  |
| 3. Browser package           | Done: `counting/wasm`, tested in Chromium, Firefox and WebKit. Not published on npm                      |
| 4. Key holder tool           | Done as a command line program. Messages are files in a folder; there is no transport over the network   |
| 5. Checking by anyone        | Done: receipts, `counting check`, `readOutcome`                                                          |
| 6. Taking part without a name | **Open.** Needed before people, not firms, are asked                                                     |
| 7. Rules for rounds          | Done for the common cases, see PROTOCOL.md                                                               |
| 8. Review                    | **Open.** PROTOCOL.md ends with the questions for it                                                     |
| 9. Releases                  | Prepared: same sources give the same bytes, hashes, draft release for a tag `counting-v*`. None made yet |

Also open:

- **A way for messages over the network.** The program works with a folder. An application has to
  bring the messages to the key holders and back, or the program learns to fetch them itself.
- **A program with windows.** Key holders in law or audit firms will not use a command line.
- **elastic-elgamal 0.4.** The version in use depends on two libraries with known weaknesses that do not
  apply here (`counting/.cargo/audit.toml` says why). Change when 0.4 is released.
- **Signed programs** for macOS and Windows, or the systems warn when they are opened.

### Step 6: taking part without a name

For firms the list of participants may be visible. For people it must not be, and still nobody may
take part twice. Blind signatures ([RFC 9474](https://www.rfc-editor.org/rfc/rfc9474)) solve this:
the organiser signs one token per member without seeing it, and nobody can link the token to the
member later. The network address and the time of an upload can still give a person away, and need
their own answer.

Done when the organiser, the server and one key holder together cannot tell who sent an upload.

## Measured

December 2026, two CPU cores, one used, sending and storing not included:

| Round                  | Encrypt, prove and check in Chrome | Check in Node.js | Upload |
| ---------------------- | ---------------------------------- | ---------------- | ------ |
| 10 questions, yes/no   | 12 ms                              | 7 ms             | 5 kB   |
| 20 questions, yes/no   | 21 ms                              | 12 ms            | 10 kB  |
| One question, 1 of 5   | 7 ms                               | 5 ms             | 3 kB   |

The WebAssembly file has 497 kB, 196 kB compressed. 10,000 uploads with ten answers are checked in
a bit more than a minute.

## Later

- **Quantum computers.** Stored uploads could be read one day. Until a lattice-based scheme with
  equally simple proofs exists, uploads are deleted after the count.
- **Averages and sums of exact numbers.** Possible with range proofs. One large firm can dominate a
  sum, so this needs its own rules first.
