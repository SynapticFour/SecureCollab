# Protocol, version 1

For reviewers and for other implementations. The code follows this text; where they differ, that is
a bug. The format may change until version 1.0 of the library.

## Promises

Assume that participants use an unchanged client, that at most one of the three key holders is
dishonest, and that the discrete logarithm and decisional Diffie-Hellman problems in ristretto255
are hard.

1. **Secrecy.** Server, organiser, other participants and one key holder together learn no single
   answer. They learn the sums of groups that were opened, and what follows from them.
2. **Small groups.** No sum of fewer than `min_group` uploads is opened, and never fewer than 5.
3. **Once.** In one round, the sums of one list are opened, not of two. If a key holder is missing,
   this depends on the two others comparing the list on another way than through the server.
4. **Valid answers.** Every counted answer is 0 or 1, or exactly one option, and was made by the
   member that signed it, for this round, group and question.
5. **Checkable.** Whoever has all messages can check every step. A wrong contribution is noticed and
   attributed to its key holder.
6. **No single point of failure.** One key holder may disappear after the key is ready.

## What it does not promise

- **Two dishonest key holders** can open single answers.
- **Wrong client.** A server that delivers the web page can deliver another one that sends the
  answers in the clear. Reproducible builds, published hashes and the program for offline answers
  make this detectable, not impossible.
- **Wrong members.** The organiser decides who is a member and which uploads count. With all but one member of a group under
  its control it can subtract. Each key holder sees the names before it helps.
- **Swapped keys of members.** A server that passes the members' keys to the organiser can put its
  own in their place. It learns nothing about the real answers, but theirs are missing and invented
  ones are counted. Participants notice it with their receipt, if they look.
- **Being left out.** Server or organiser can leave out an upload. The receipt shows it, if the
  participant looks after the closing. The program does not wait for that.
- **Who took part** is visible, with group and time. There is no anonymous participation yet.
- **Exact counts** are visible to whoever has the contributions, and so to the server.
- **Other rounds.** A key holder refuses rounds too close to those it has helped with (below). It
  does not know rounds with other key holders.
- **Truth.** Nobody can tell whether an answer is honest.
- **Quantum computers.** Stored uploads could be read by a large one. Delete them after the count.
- **Forgetting.** A key part is deleted by replacing an encrypted file. Copies of the old file, or
  remains on the disk, can be opened with the passphrase. Do not keep backups of it: two of three
  parts are enough, that is the backup.
- **Side channels** of the libraries were not examined.

## Messages

A message is a JSON object with exactly these fields. Binary values are base64url without padding.

| Field       | Content                                |
| ----------- | -------------------------------------- |
| `type`      | `counting/1/` and the name             |
| `body`      | the bytes of a JSON object             |
| `key`       | Ed25519 public key of the sender       |
| `signature` | Ed25519 signature over the signed bytes |

The signed bytes are: length of `type` in decimal, space, `type`, space, length of `body` in bytes in
decimal, space, `body`. The signature covers the bytes as sent, so JSON is never written again to
check it. Signatures are checked strictly (RFC 8032, no small-order keys).

The **id** of a message is SHA-256 of the signed bytes followed by the 32 bytes of `key`. The
signature is not part of it. A reader refuses unknown fields, bodies over 8 MiB, and texts that are
empty, longer than 1000 bytes, or have control characters or hidden characters that change the
direction of text.

| Type           | From        | Body                                                                                    |
| -------------- | ----------- | --------------------------------------------------------------------------------------- |
| `card`         | key holder  | `name`, `signing_key` (Ed25519), `exchange_key` (X25519)                                |
| `plan`         | organiser   | `title`, `questions` (`text`, `options`), `groups`, `min_group`, three `key_holders`, `nonce` |
| `commit`       | key holder  | `plan`, `commitment`                                                                    |
| `reveal`       | key holder  | `plan`, ids of the three `commits`, `part` (polynomial, proof of possession, opening)   |
| `deal`         | key holder  | `plan`, ids of the three `reveals`, `to`, `sealed`                                      |
| `ready`        | key holder  | `plan`, the three public `keys` of the parts                                            |
| `upload`       | participant | `round`, `group`, `answers`                                                             |
| `closing`      | organiser   | `round`, `version`, `members` (`name`, `group`, `key`), ids of the `uploads` that count |
| `confirm`      | key holder  | `round`, id of the `closing`, `accepted` (sorted ids), `rejected` (with reasons)        |
| `contribution` | key holder  | `round`, `list`, `groups` with a `share` and `proof` per value                          |

Two derived names:

- **round** = SHA-256(`counting/1/round` ‖ id of the plan ‖ the three public keys)
- **list** = SHA-256(`counting/1/list` ‖ id of the closing ‖ the accepted ids, sorted by bytes)

## Creating the key

Pedersen's distributed key generation with 2 of 3 over ristretto255, as provided by
`elastic-elgamal` (`dkg`).

1. Each key holder checks the plan, with a person, and sends a **commit**: a hash of its public part.
2. With all three commits it sends a **reveal**: the public part, the opening, a proof of possession,
   and which commits it saw. If another one saw different commits, it stops. No one can choose its
   part after seeing the others.
3. With all three reveals it sends one **deal** to each of the two others: their secret share,
   encrypted with HPKE (RFC 9180, base mode, X25519, HKDF-SHA256, ChaCha20-Poly1305). `info` is
   `counting/1/deal` ‖ id of the plan ‖ sender ‖ receiver (one byte each).
4. With both deals it checks the shares against the public parts and sends **ready** with the three
   public keys.

A round is open when all three name the same keys. The joint key is computed from them, and the
library checks that they lie on one polynomial. Two different messages of the same type from one key
holder stop the creation. Then the organiser needs a new plan.

## An upload

For each question one value (yes or no), or one per option. A value `v` is `(rG, vG + rK)` with the
joint key `K`, and has a range proof for 0 or 1. For options a Chaum-Pedersen proof shows that the sum
of the values is 1. All proofs are non-interactive with a Merlin transcript `counting/1/answer` that
starts with

`round`, `sender` (signing key), `group`, `question` (index), then `slot` (index) or `sum` = `one`.

So a proof is worth nothing under another name, in another group, round or place. The test
`answers_of_somebody_else_are_worthless` tries this with the original left out.

The library does not hand out the randomness `r`, which the sum proof needs. The code draws `r` twice
from the same 32-byte seed (ChaCha20): once inside the library and once for itself. It then checks its
own upload and fails if the two differ.

## Counting

The organiser ends the time for answers with a **closing**. It names the members and the uploads that
are to be counted. From then on everybody computes the same from the same messages:

1. Take the closing with the highest `version`; two with the same version are an error.
2. Take exactly the uploads it names. If one is not there, stop.
3. Leave out uploads with a wrong signature, from somebody who is not a member or in another group,
   with an invalid proof, or with values that another upload has. If a member has two uploads, leave
   out both.
4. Add the values per group and question.

Each key holder does this itself, shows the result to a person and sends a **confirm**. It confirms
only if at least one group is large enough and no round it helped with before is too close. **It
confirms one list per round and never another one.**

It **contributes** only to the list it has confirmed, once, and only if both others have confirmed the
same list and nobody has confirmed another one. The state without the key part is saved before the
contribution is sent.

### Why all three must confirm

Two are enough to open a sum, but not to agree on one. Let C be dishonest and work with the server. It
tells A that it confirms list 1, and B that it confirms list 2, which has one upload less. If A and B
each were content with one other confirmation, A and C would open list 1, B and C list 2, and the
difference would be one participant's answers. With three confirmations A sees that B has not
confirmed list 1. The test `one_dishonest_key_holder_cannot_have_two_lists_opened` tries this.

If a key holder is really gone, a person can say so (`without`). C could claim the same to both
others, so A must try to reach B, and compare the number of the list with the one it goes on with, on
another way than through the server.

A contribution has, for each value of each large group, the share `x_i · R` of the sum `(R, B)` and a
proof that it fits the key holder's public key. The state without the key part is saved before the
contribution is sent.

Two contributions for the same list open the sums. The result is looked up in a table from 0 to the
size of the group.

## Too close to an earlier round

Results of two rounds can be subtracted. A key holder compares each group, and all groups together,
with those of rounds it helped with in the last 270 days that share a question. If they overlap and
one to four members are in one but not in the other, it refuses. Members are compared by name.

This stops the common cases. It is not complete, because more than two results can be combined.

## Publishing

`publish` rounds to steps of ten percent. Counts of 0 and 1 become "at most", counts of all and all
but one become "at least". The exact counts stay in the messages.

## Questions for a review

1. Is the use of range proofs and the sum proof with the transcript above sound, and are the proofs
   non-malleable enough for promise 4?
2. Is drawing the randomness twice from one seed harmless?
3. Does the key creation keep its promise if one key holder is dishonest and the server chooses the
   order and the receivers of messages?
4. Do single confirmations by all three give promise 3 if one key holder is dishonest? Is the way
   around a missing one acceptable?
5. `elastic-elgamal` 0.3.1 itself has not been audited. Is it correct, and is its handling of secrets
   good enough?
6. Are the rules between rounds sensible, and which simple attack do they miss?
