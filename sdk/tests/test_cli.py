# SPDX-License-Identifier: Apache-2.0
"""The CLI must start, and calls must carry the saved token."""
import json

from click.testing import CliRunner

from securecollab import audit
from securecollab.cli import cli
from securecollab.crypto import _sha3, local_state_path
from securecollab.http import _auth_headers, _token_path


def test_every_command_has_help():
    for name in cli.commands:
        result = CliRunner().invoke(cli, [name, "--help"])
        assert result.exit_code == 0, (name, result.output)


def test_saved_token_is_used_for_its_email_only(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURECOLLAB_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("SECURECOLLAB_TOKEN", raising=False)
    _token_path("A@test.com").write_text("abc")
    assert _auth_headers(email="a@test.com") == [("Authorization", "Bearer abc")]
    assert _auth_headers(email="b@test.com") == []


def _trail(*hashes: str) -> list[dict]:
    entries, previous = [], "0" * 64
    for value in hashes:
        details = {"commitment_hash": value}
        entry_hash = _sha3(f"dataset_uploadeda@test.com{json.dumps(details, sort_keys=True)}t{previous}")
        entries.append({
            "action_type": "dataset_uploaded", "actor_email": "a@test.com", "details": details,
            "created_at": "t", "previous_hash": previous, "entry_hash": entry_hash,
        })
        previous = entry_hash
    return entries


def test_dropped_and_added_uploads_are_noticed(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURECOLLAB_STATE_DIR", str(tmp_path))
    record = {"institution_email": "a@test.com", "commitment_hash": "h1"}
    log = local_state_path("commitments", "1.log")
    log.write_text(json.dumps(record) + "\n" + json.dumps({**record, "confirmed": True}) + "\n")
    for hashes, ok in ((("h1",), True), ((), False), (("h1", "h2"), False)):
        monkeypatch.setattr(audit, "api_get", lambda *a, _h=hashes, **k: _trail(*_h))
        result = audit.verify_audit_trail("1", "http://x", "a@test.com")
        assert result["chain_valid"] and result["own_entries_verified"] is ok
