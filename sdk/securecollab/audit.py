# SPDX-License-Identifier: Apache-2.0
"""Local audit log management and verification."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .crypto import _sha3, local_state_path
from .http import api_get

INITIAL_HASH = "0" * 64


def _local_audit_path(institution_email: str) -> Path:
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in institution_email)
    return local_state_path("audit", f"{safe}_local_audit.jsonl")


def write_local_audit(institution_email: str, action: str, details: dict) -> str:
    path = _local_audit_path(institution_email)
    ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    payload = {"action": action, "timestamp": ts_str, "details": details}
    payload_str = json.dumps(payload, sort_keys=True)
    entry_hash = _sha3(payload_str)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps({"payload": payload, "entry_hash": entry_hash}, sort_keys=True) + "\n")
    return entry_hash


def verify_audit(api_base_url: str, study_id: int, local_audit_path: str = "") -> dict:
    return verify_audit_trail(str(study_id), api_base_url)


def verify_audit_trail(study_id: str, api_base_url: str, institution_email: str = "") -> dict[str, Any]:
    data = api_get(api_base_url, f"/studies/{study_id}/audit_trail", email=institution_email)
    if not isinstance(data, list):
        return {"chain_valid": False, "own_entries_verified": False, "anomalies": ["Audit trail response was not a list"], "total_entries": 0}
    anomalies = []
    prev_hash = INITIAL_HASH
    for i, e in enumerate(data):
        entry_hash = e.get("entry_hash", "")
        previous_hash = e.get("previous_hash", "")
        if previous_hash != prev_hash:
            anomalies.append(f"Entry {i}: previous_hash does not match the previous entry_hash.")
        ts_str = e.get("created_at", "")
        details_str = json.dumps(e.get("details") if isinstance(e.get("details"), dict) else {}, sort_keys=True)
        payload = f"{e.get('action_type', '')}{e.get('actor_email', '')}{details_str}{ts_str}{previous_hash}"
        expected = _sha3(payload)
        if entry_hash != expected:
            anomalies.append(f"Entry {i}: entry_hash does not match the recomputed hash.")
        prev_hash = entry_hash
    chain_valid = len(anomalies) == 0
    own_verified = True
    commit_log = local_state_path("commitments", f"{study_id}.log")
    if institution_email and commit_log.exists():
        sent: set[str] = set()
        confirmed: set[str] = set()
        for line in commit_log.read_text(encoding="utf-8").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("institution_email") == institution_email:
                sent.add(rec.get("commitment_hash", ""))
                if rec.get("confirmed"):
                    confirmed.add(rec.get("commitment_hash", ""))
        on_server = {
            (e.get("details") or {}).get("commitment_hash", "")
            for e in data
            if e.get("action_type") == "dataset_uploaded" and e.get("actor_email") == institution_email
        }
        if sent and not on_server <= sent:
            own_verified = False
            anomalies.append("The server lists an upload for this institution that was not made here.")
        if not confirmed <= on_server:
            own_verified = False
            anomalies.append("An upload that the server had confirmed is missing from the audit trail.")
    return {
        "chain_valid": chain_valid,
        "own_entries_verified": own_verified,
        "anomalies": anomalies,
        "total_entries": len(data),
    }
