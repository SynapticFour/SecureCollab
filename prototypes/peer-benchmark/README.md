# Peer comparison without insight (prototype)

Firms want to know how common a security measure is among firms of their size. Nobody wants to
hand over a list of their own gaps. This prototype counts the answers while they stay encrypted.

**It is a basis for conversation, not a product.** Firms and answers are invented, the
cryptography is real ([OpenFHE](https://github.com/openfheorg/openfhe-development), threshold BFV,
BSD licence). Do not use it with real answers; see "What is missing".

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt   # Python 3.12
.venv/bin/python demo.py page.html    # runs the protocol, writes the page (in German)
.venv/bin/pip install pytest && .venv/bin/python -m pytest
```

## How it works

1. Three independent key holders create one public key together. Each keeps a part of the
   decryption key, and the parts are never put together.
2. Each firm encrypts its yes/no answers, signs them and uploads them (about 1 MB).
3. Each key holder checks the uploads against its own list of firms, adds the encrypted answers
   of each size class itself, and helps to decrypt the sum only for at least five firms.
4. After that it deletes its key part. Shares are published rounded, and "all" or "none" only as
   a limit.

The operator of the server has no key part. The tests show that a key holder refuses a single
firm, a small group, a repeated or unknown firm, edited uploads, another round and a second
decryption, and that two key parts give no result.

All parties run in one process here. There is no network protocol, no storage and no login.

## What is missing

The protocol assumes that everybody follows it and is merely curious.

| Gap | Effect today | What would close it |
|---|---|---|
| No proof of correct answers | **A firm working with the server can read another firm's answers** by uploading a scaled copy of them. `test_known_gap_...` performs this attack. Alone, a firm can spoil a round. | Zero-knowledge proof that an upload holds only 0 or 1 and was made by its sender |
| No proof for the key parts | The last key holder could replace the joint key by its own | Commitments and proofs during key creation |
| Invented members | Firms that work together can subtract their own answers from the sum | Key holders check who takes part; larger groups |
| Several rounds | If one firm joins between two rounds, the difference says something about it | Fixed rules for when a new round may appear |
| A key holder drops out | No result, the round starts again with new keys | Threshold such as 2 of 3 |
| Visible data | Names, size classes, and the exact sums for whoever joins the partial results | Decide per use |
| Review | None by an independent cryptographer | Needed before any real answer is processed |
