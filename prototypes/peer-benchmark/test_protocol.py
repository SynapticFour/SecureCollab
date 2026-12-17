# SPDX-License-Identifier: Apache-2.0
"""Each test is one promise of the README, or one attack on it."""
from dataclasses import replace

import pytest

import protocol
from protocol import Firm, KeyHolder, Refused, Server, Upload, combine, create_round, published_share

QUESTIONS = ["a", "b", "c", "d"]
ANSWERS = [[True, False, i % 2 == 0, i < 3] for i in range(6)]


@pytest.fixture
def setting():
    firms = [Firm(f"F{i}", "small") for i in range(6)] + [Firm(f"G{i}", "large") for i in range(4)]
    members = {f.name: (f.size_class, f.identity) for f in firms}
    holders = [KeyHolder(n, dict(members)) for n in ("association", "auditor", "lawyer")]
    round_ = create_round("2026-Q4", QUESTIONS, holders)
    server = Server(round_)
    for firm, answers in zip(firms, ANSWERS + ANSWERS[:4]):
        server.receive(firm.upload(round_, answers))
    return firms, holders, round_, server


def test_counts_are_exact_and_small_groups_stay_closed(setting):
    _, holders, round_, server = setting
    partials = [h.help_decrypt(round_, server.uploads) for h in holders]
    assert set(partials[0]) == {"small"}  # four large firms are too few
    assert combine([p["small"] for p in partials], 4) == [6, 0, 3, 3]


def test_result_has_no_exact_extremes(setting):
    _, holders, _, server = setting
    shares = server.finish(holders)["small"]["shares"]
    assert [s["kind"] for s in shares] == ["at_least", "at_most", "about", "about"]


def test_two_of_three_key_holders_learn_nothing(setting):
    _, holders, round_, server = setting
    partials = [h.help_decrypt(round_, server.uploads)["small"] for h in holders]
    for pair in (partials[:2], partials[1:], partials[::2]):
        assert combine(pair, 4) != [6, 0, 3, 3]


@pytest.mark.parametrize("attack", ["single", "repeat", "foreign", "edited", "moved", "other_round"])
def test_server_cannot_trick_a_key_holder(setting, attack):
    firms, holders, round_, server = setting
    uploads = list(server.uploads)
    if attack == "single":
        uploads = uploads[:1]
    elif attack == "repeat":
        uploads = uploads[:1] * 6
    elif attack == "foreign":  # five invented firms around a real one
        uploads = uploads[:1] + [Firm(f"X{i}", "small").upload(round_, [False] * 4) for i in range(5)]
    elif attack == "edited":  # the answers of one firm replaced by another's
        uploads[1] = replace(uploads[1], answers=uploads[0].answers)
    elif attack == "moved":
        uploads[0] = replace(uploads[0], size_class="large")
    else:
        round_ = replace(round_, round_id="2027-Q1")
    with pytest.raises(Refused):
        holders[0].help_decrypt(round_, uploads)


def test_each_round_is_decrypted_once(setting):
    """Otherwise the difference of two sums would be one firm's answers."""
    _, holders, round_, server = setting
    server.finish(holders)
    with pytest.raises(Refused, match="closed"):
        holders[0].help_decrypt(round_, server.uploads[1:])


def test_equal_answers_look_different(setting):
    firms, _, round_, _ = setting
    assert firms[0].upload(round_, ANSWERS[0]).answers != firms[0].upload(round_, ANSWERS[0]).answers


def test_an_impossible_count_is_not_published():
    with pytest.raises(Refused):
        published_share(7, 6)


def test_published_shares():
    assert published_share(0, 5) == published_share(1, 5) == {"kind": "at_most", "percent": 20}
    assert published_share(4, 5) == published_share(5, 5) == {"kind": "at_least", "percent": 80}
    assert published_share(3, 7) == {"kind": "about", "percent": 40}


def test_upload_shows_only_name_and_class(setting):
    *_, server = setting
    assert set(Upload.__dataclass_fields__) == {"firm", "size_class", "answers", "signature"}
    assert protocol.MIN_GROUP == 5 and len(server.uploads[0].answers) > 100_000


def test_known_gap_a_member_working_with_the_server_can_read_one_firm(setting):
    """NOT a promise: this attack works today. See "What is missing" in the README.

    F5 sends a copy of F0's encrypted answers times 1000 instead of its own. The sum then
    shows F0's answers in the thousands. Closing this needs a proof that an upload holds only
    0 or 1 and was made by its sender. When that exists, this test has to be turned around.
    """
    firms, holders, round_, server = setting
    context = protocol.new_context()
    stolen = protocol._ciphertext(server.uploads[0].answers)
    scaled = context.EvalMult(stolen, context.MakePackedPlaintext([1000] * 4))
    draft = Upload("F5", "small", protocol.fhe.Serialize(scaled, protocol.fhe.BINARY))
    forged = replace(draft, signature=firms[5]._signing_key.sign(draft.signed_bytes(round_)))
    uploads = server.uploads[:5] + [forged]
    partials = [h.help_decrypt(round_, uploads)["small"] for h in holders]
    assert [n >= 1000 for n in combine(partials, 4)] == ANSWERS[0]
