# SPDX-License-Identifier: Apache-2.0
"""Peer comparison of yes/no answers that no single party can read.

Roles
  Firm       encrypts its own answers and signs the upload.
  Server     stores uploads, and adds up what the key holders returned. Has no key.
  KeyHolder  holds one part of the decryption key. All parts are needed.

The rule that protects a firm is enforced by every key holder, not by the server: a key
holder checks the uploads and adds them up itself, and only then helps to decrypt that
sum. A server that asks for a single firm, or for a group that is too small, gets nothing.

This holds as long as everybody follows the protocol and is merely curious. A firm or key
holder that cheats on purpose can break it; the README lists how, and what would stop it.

The cryptography is OpenFHE's threshold BFV (exact integers), used as provided.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace

import openfhe as fhe
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MIN_GROUP = 5
KEY_HOLDERS = 3


class Refused(Exception):
    """A key holder or the server declines a request."""


def new_context() -> fhe.CryptoContext:
    """Public parameters. Every party creates the same ones for itself."""
    params = fhe.CCParamsBFVRNS()
    params.SetPlaintextModulus(65537)
    params.SetMultiplicativeDepth(1)
    params.SetSecurityLevel(fhe.HEStd_128_classic)
    params.SetThresholdNumOfParties(KEY_HOLDERS)
    # A partial decryption carries noise that hides the key part behind it.
    params.SetMultipartyMode(fhe.NOISE_FLOODING_MULTIPARTY)
    context = fhe.GenCryptoContext(params)
    for feature in (fhe.PKE, fhe.KEYSWITCH, fhe.LEVELEDSHE, fhe.ADVANCEDSHE, fhe.MULTIPARTY):
        context.Enable(feature)
    return context


def _ciphertext(raw: bytes):
    return fhe.DeserializeCiphertextString(raw, fhe.BINARY)


@dataclass(frozen=True)
class Round:
    """One comparison. The key belongs to this round only."""

    round_id: str
    questions: tuple[str, ...]
    public_key: bytes

    def digest(self) -> bytes:
        head = json.dumps([self.round_id, self.questions]).encode()
        return hashlib.sha256(len(head).to_bytes(4, "big") + head + self.public_key).digest()


@dataclass(frozen=True)
class Upload:
    """What leaves a firm. Name and size class are readable, the answers are not."""

    firm: str
    size_class: str
    answers: bytes
    signature: bytes = b""

    def signed_bytes(self, round_: Round) -> bytes:
        head = json.dumps([self.firm, self.size_class]).encode()
        return round_.digest() + len(head).to_bytes(4, "big") + head + self.answers


class Firm:
    def __init__(self, name: str, size_class: str) -> None:
        self.name, self.size_class = name, size_class
        self._signing_key = Ed25519PrivateKey.generate()
        self.identity = self._signing_key.public_key().public_bytes_raw()

    def upload(self, round_: Round, answers: list[bool]) -> Upload:
        if len(answers) != len(round_.questions):
            raise ValueError("One answer per question")
        context = new_context()
        public_key = fhe.DeserializePublicKeyString(round_.public_key, fhe.BINARY)
        encoded = context.MakePackedPlaintext([int(a) for a in answers])
        encrypted = fhe.Serialize(context.Encrypt(public_key, encoded), fhe.BINARY)
        draft = Upload(self.name, self.size_class, encrypted)
        return replace(draft, signature=self._signing_key.sign(draft.signed_bytes(round_)))


class KeyHolder:
    """One of the independent parties. ``members`` are the firms it has checked itself."""

    def __init__(self, name: str, members: dict[str, tuple[str, bytes]]) -> None:
        self.name = name
        self.members = members  # firm -> (size class, signature key)
        self._part = None
        self._leads = False
        self.public_key = b""

    def create_key_part(self, previous_public_key: bytes | None) -> bytes:
        """Add an own part to the joint key. Returns the public key so far."""
        context = new_context()
        self._leads = previous_public_key is None
        if previous_public_key is None:
            pair = context.KeyGen()
        else:
            previous = fhe.DeserializePublicKeyString(previous_public_key, fhe.BINARY)
            pair = context.MultipartyKeyGen(previous)
        self._part = pair.secretKey
        self.public_key = fhe.Serialize(pair.publicKey, fhe.BINARY)
        return self.public_key

    def help_decrypt(self, round_: Round, uploads: list[Upload]) -> dict[str, bytes]:
        """Partial decryptions of the sums per size class. Works once, then the part is gone."""
        if self._part is None:
            raise Refused(f"{self.name}: this round is closed, the key part is deleted")
        groups = checked_groups(round_, uploads, self.members)
        large_enough = {name: group for name, group in groups.items() if len(group) >= MIN_GROUP}
        if not large_enough:
            raise Refused(f"{self.name}: no size class has {MIN_GROUP} firms")
        context = new_context()
        step = context.MultipartyDecryptLead if self._leads else context.MultipartyDecryptMain
        result = {
            name: fhe.Serialize(step([add_up(context, group)], self._part)[0], fhe.BINARY)
            for name, group in large_enough.items()
        }
        self._part = None
        return result


def checked_groups(
    round_: Round, uploads: list[Upload], members: dict[str, tuple[str, bytes]]
) -> dict[str, list[Upload]]:
    """Group uploads by size class. Any upload that is not in order stops everything."""
    names = [u.firm for u in uploads]
    if len(set(names)) != len(names):
        raise Refused("A firm appears twice")
    groups: dict[str, list[Upload]] = {}
    for upload in uploads:
        size_class, identity = members.get(upload.firm, ("", b""))
        if not identity:
            raise Refused(f"Unknown firm: {upload.firm}")
        if size_class != upload.size_class:
            raise Refused(f"Wrong size class: {upload.firm}")
        try:
            key = Ed25519PublicKey.from_public_bytes(identity)
            key.verify(upload.signature, upload.signed_bytes(round_))
        except InvalidSignature as e:
            raise Refused(f"Signature does not match: {upload.firm}") from e
        groups.setdefault(size_class, []).append(upload)
    return groups


def add_up(context: fhe.CryptoContext, group: list[Upload]):
    """Add encrypted answers. This is the homomorphic step."""
    total = _ciphertext(group[0].answers)
    for upload in group[1:]:
        total = context.EvalAdd(total, _ciphertext(upload.answers))
    return total


def create_round(round_id: str, questions: list[str], holders: list[KeyHolder]) -> Round:
    """Pass the public key from one key holder to the next. No part is ever sent."""
    if len(holders) != KEY_HOLDERS:
        raise ValueError(f"{KEY_HOLDERS} key holders are needed")
    public_key = None
    for holder in holders:
        public_key = holder.create_key_part(public_key)
    assert public_key is not None
    return Round(round_id, tuple(questions), public_key)


class Server:
    """Collects uploads and publishes results. Everything here may be stolen."""

    def __init__(self, round_: Round) -> None:
        self.round = round_
        self.uploads: list[Upload] = []

    def receive(self, upload: Upload) -> None:
        self.uploads.append(upload)

    def finish(self, holders: list[KeyHolder]) -> dict[str, dict]:
        partials = [holder.help_decrypt(self.round, self.uploads) for holder in holders]
        sizes = {name: 0 for name in partials[0]}
        for upload in self.uploads:
            if upload.size_class in sizes:
                sizes[upload.size_class] += 1
        return {
            name: {
                "firms": size,
                "shares": [
                    published_share(count, size)
                    for count in combine([p[name] for p in partials], len(self.round.questions))
                ],
            }
            for name, size in sizes.items()
        }


def combine(partials: list[bytes], length: int) -> list[int]:
    """Join partial decryptions. With one missing, the numbers are meaningless."""
    plain = new_context().MultipartyDecryptFusion([_ciphertext(p) for p in partials])
    plain.SetLength(length)
    return list(plain.GetPackedValue())


def published_share(count: int, size: int) -> dict:
    """Coarsen a count for publication.

    "All" or "none" would reveal the answer of every firm, and with "all but one" the one
    firm knows the answers of all others. Both ends are therefore only given as a limit.
    """
    if not 0 <= count <= size:
        raise Refused("Impossible count: a firm sent something other than yes or no")
    if count <= 1:
        return {"kind": "at_most", "percent": -(-100 // size)}
    if count >= size - 1:
        return {"kind": "at_least", "percent": 100 * (size - 1) // size}
    return {"kind": "about", "percent": round(10 * count / size) * 10}
