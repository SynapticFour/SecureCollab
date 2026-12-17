# SPDX-License-Identifier: Apache-2.0
"""Study workflow: verify key, encrypt+upload, authorization shares, reports."""
from __future__ import annotations

import base64
import getpass
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .audit import write_local_audit
from .crypto import (
    _secret_key_path,
    _sha3,
    encrypt_csv_with_public_context,
    load_secret_key,
    local_state_path,
    public_key_path,
)
from .exceptions import APIError, CryptoError, SchemaError
from .http import api_get, api_post
from .schema import analyze_csv_columns


def analyze_local_schema(csv_path: str) -> dict[str, Any]:
    try:
        return analyze_csv_columns(csv_path)
    except SchemaError as e:
        return {"columns": [], "error": str(e)}


def verify_study_public_key(study_id: str, api_base_url: str, email: str = "") -> dict[str, Any]:
    data = api_get(api_base_url, f"/studies/{study_id}/public_key", email=email)
    if not isinstance(data, dict):
        raise APIError("Invalid public_key response")
    combined_b64 = data.get("combined_public_key") or ""
    server_fp = data.get("public_key_fingerprint") or ""
    participants = data.get("upload_commitments", [])
    if not combined_b64:
        return {
            "verified": False,
            "fingerprint": "",
            "participants": participants,
            "key_model": data.get("key_model"),
            "error": "No public key on the server. The study may not be active yet.",
        }
    raw = base64.b64decode(combined_b64)
    local_fp = _sha3(raw)
    return {
        "verified": local_fp == server_fp,
        "fingerprint": local_fp,
        "participants": participants,
        "key_model": data.get("key_model"),
        "combined_public_key": combined_b64,
    }


def submit_study_key(
    study_id: str, institution_email: str, api_base_url: str, password: str
) -> dict[str, Any]:
    """Creator only: give the study its public key. Prepares the key of all uploads."""
    secret_ctx = load_secret_key(institution_email, password)
    public_ctx = public_key_path(institution_email).read_bytes()
    resp = api_post(
        api_base_url,
        f"/studies/{study_id}/key",
        data={
            "public_key_share": base64.b64encode(public_ctx).decode("ascii"),
            "key_commitment": _sha3(secret_ctx),
        },
        email=institution_email,
    )
    write_local_audit(institution_email, "study_key_submitted", {"study_id": study_id})
    return resp


def join_study(
    study_id: str,
    institution_email: str,
    institution_name: str,
    invite_code: str,
    api_base_url: str,
    password: str,
) -> dict[str, Any]:
    """Join with the commitment of the local key. The key itself is not sent."""
    resp = api_post(
        api_base_url,
        f"/studies/{study_id}/join",
        data={
            "institution_email": institution_email,
            "institution_name": institution_name,
            "key_commitment": _sha3(load_secret_key(institution_email, password)),
            "invite_code": invite_code,
        },
        email=institution_email,
    )
    write_local_audit(institution_email, "study_joined", {"study_id": study_id})
    return resp


def finalize_job(
    job_id: str, institution_email: str, api_base_url: str, password: str
) -> dict[str, Any]:
    """Fetch a released result and decrypt it. Works only with the creator's secret key."""
    job = api_get(api_base_url, f"/jobs/{job_id}/result", email=institution_email)
    if not isinstance(job, dict) or not job.get("result_json"):
        status = job.get("status") if isinstance(job, dict) else "unknown"
        raise APIError(f"No released result for job {job_id} (status: {status})")
    result = job["result_json"]
    secret_ctx = load_secret_key(institution_email, password)
    own_key = _sha3(public_key_path(institution_email).read_bytes())
    if result.get("key_fingerprint", own_key) != own_key:
        raise CryptoError("This result belongs to another key. Only the study creator can decrypt it.")
    return finalize_encrypted_result(secret_ctx, result)


def run_dry_run(
    csv_path: str,
    study_id: str,
    institution_email: str,
    api_base_url: str,
) -> dict[str, Any]:
    path = Path(csv_path)
    if not path.exists():
        return {"schema_valid": False, "issues": ["File not found"], "algorithms_tested": []}
    try:
        resp = api_post(
            api_base_url,
            f"/studies/{study_id}/synthetic/upload",
            form={"institution_email": institution_email},
            file_path=path,
            file_field="file",
            email=institution_email,
        )
    except (APIError, OSError) as e:
        return {"schema_valid": False, "issues": [str(e)], "algorithms_tested": []}
    write_local_audit(
        institution_email,
        "dry_run_completed",
        {"study_id": study_id, "schema_valid": resp.get("schema_valid")},
    )
    return resp


def encrypt_and_upload(
    csv_path: str,
    study_id: str,
    institution_email: str,
    api_base_url: str,
) -> dict[str, Any]:
    csv_file = Path(csv_path)
    if not csv_file.exists():
        return {"commitment_hash": "", "verified": False, "columns_encrypted": [], "error": "CSV file not found."}
    out = verify_study_public_key(study_id, api_base_url, email=institution_email)
    if not out.get("verified"):
        return {
            "commitment_hash": "",
            "verified": False,
            "columns_encrypted": [],
            "error": out.get("error") or "Study public key could not be verified.",
        }
    fingerprint = out["fingerprint"]
    combined_b64 = out.get("combined_public_key") or ""
    ctx_bytes = base64.b64decode(combined_b64)
    try:
        blob, numeric_columns, _n = encrypt_csv_with_public_context(csv_file, ctx_bytes)
    except CryptoError as e:
        return {"commitment_hash": "", "verified": False, "columns_encrypted": [], "error": str(e)}
    ts_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    commitment_hash = _sha3(blob, fingerprint, ts_str, institution_email)
    commit_log_path = local_state_path("commitments", f"{study_id}.log")
    entry = {
        "timestamp": ts_str,
        "commitment_hash": commitment_hash,
        "dataset": csv_file.name,
        "institution_email": institution_email,
    }
    with open(commit_log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    tmp_file = local_state_path("tmp", f"upload_{study_id}_{os.getpid()}.bin")
    tmp_file.write_bytes(blob)
    try:
        resp = api_post(
            api_base_url,
            f"/studies/{study_id}/upload_dataset",
            form={
                "institution_email": institution_email,
                "dataset_name": csv_file.stem,
                "columns": json.dumps(numeric_columns),
                "commitment_timestamp": ts_str,
            },
            file_path=tmp_file,
            file_field="file",
            email=institution_email,
        )
    finally:
        tmp_file.unlink(missing_ok=True)
    server_commitment = resp.get("commitment_hash", "")
    verified = server_commitment == commitment_hash
    if verified:
        # verify-audit can now tell a dropped upload from one that never arrived.
        with open(commit_log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({**entry, "confirmed": True}) + "\n")
    write_local_audit(
        institution_email,
        "encrypt_and_upload",
        {
            "study_id": study_id,
            "commitment_hash": commitment_hash,
            "verified": verified,
            "columns_encrypted": numeric_columns,
        },
    )
    return {"commitment_hash": commitment_hash, "verified": verified, "columns_encrypted": numeric_columns}


def compute_decryption_share(
    study_id: str,
    job_id: str,
    institution_email: str,
    api_base_url: str,
    password: str | None = None,
    token: str = "",
) -> dict[str, Any]:
    """Submit an authorization share bound to the local secret-context commitment.

    This is not a cryptographic partial decrypt. The server recomputes
    SHA3-256(job_id|email|key_commitment) and rejects mismatches.
    """
    if not _secret_key_path(institution_email).exists():
        return {
            "share_submitted": False,
            "job_id": job_id,
            "error": "Local secret key not found. Run generate-key first.",
        }
    if password is None:
        password = getpass.getpass("Password of the secret key: ")
    try:
        secret_ctx = load_secret_key(institution_email, password)
    except (CryptoError, FileNotFoundError):
        return {
            "share_submitted": False,
            "job_id": job_id,
            "error": "Could not decrypt the local secret key (wrong password?).",
        }
    commitment = _sha3(secret_ctx)
    decryption_share = _sha3(f"{int(job_id)}|{institution_email.strip().lower()}|{commitment}")
    try:
        api_post(
            api_base_url,
            f"/studies/{study_id}/jobs/{job_id}/submit_decryption_share",
            data={"institution_email": institution_email, "decryption_share": decryption_share},
            email=institution_email,
            token=token,
        )
    except APIError as e:
        return {"share_submitted": False, "job_id": job_id, "error": str(e)}
    write_local_audit(institution_email, "decryption_share_submitted", {"study_id": study_id, "job_id": job_id})
    return {"share_submitted": True, "job_id": job_id, "key_commitment": commitment}


def generate_study_report(study_id: str, api_base_url: str, institution_email: str = "") -> str:
    from .audit import verify_audit_trail

    protocol = api_get(api_base_url, f"/studies/{study_id}/protocol", email=institution_email)
    if not isinstance(protocol, dict):
        raise APIError("Invalid protocol response")
    audit_result = verify_audit_trail(study_id, api_base_url, institution_email)
    meta = protocol.get("study_metadata", {})
    lines = [
        f"# Verification report, study {study_id}",
        "",
        "## Study",
        f"- Name: {meta.get('name', '')}",
        f"- Status: {meta.get('status', '')}",
        f"- Threshold: {meta.get('threshold_t', '')} of {meta.get('threshold_n', '')}",
        f"- Public key fingerprint: `{meta.get('public_key_fingerprint', '')}`",
        "",
        "## Participants",
    ]
    for p in protocol.get("participants", []):
        lines.append(f"- {p.get('institution_name', '')} ({p.get('institution_email', '')})")
    lines.extend([
        "",
        "## Allowed algorithms",
        "- " + ", ".join(protocol.get("allowed_algorithms", [])),
        "",
        "## Upload commitments (server)",
    ])
    for d in protocol.get("datasets", []):
        lines.append(f"- {d.get('dataset_name', '')} / {d.get('institution_email', '')}: `{d.get('commitment_hash', '')[:24]}...`")
    lines.extend([
        "",
        "## Audit trail",
        f"- Chain valid: **{'yes' if audit_result['chain_valid'] else 'NO'}**",
        f"- Own uploads verified: **{'yes' if audit_result['own_entries_verified'] else 'NO'}**",
        f"- Entries: {audit_result['total_entries']}",
    ])
    if audit_result.get("anomalies"):
        lines.append("")
        lines.append("### Anomalies")
        for a in audit_result["anomalies"]:
            lines.append(f"- {a}")
    lines.extend([
        "",
        "## What the design does, and what it does not",
        "- Raw data leaves an institution only encrypted, with the public key of the study creator.",
        "- The server does not decrypt. Results stay encrypted until the creator finalizes them locally.",
        "- **The creator holds the only secret key.** It opens every upload of this study, if the creator obtains the file.",
        "- A commitment binds ciphertext, key fingerprint, time and institution.",
        "- The audit trail is hash-chained. A changed entry shows; a trail that the operator rebuilds as a whole does not.",
        "- A release share is an authorization, not a partial decryption.",
        "",
        f"*Created: {datetime.now(timezone.utc).isoformat()}*",
    ])
    report = "\n".join(lines)
    out_path = Path(f"{study_id}_verification_report.md")
    out_path.write_text(report, encoding="utf-8")
    return str(out_path)


def finalize_encrypted_result(secret_context_bytes: bytes, result: dict[str, Any]) -> dict[str, Any]:
    """Decrypt encrypted sufficient statistics locally."""
    from .finalize import finalize_encrypted_result as _finalize

    return _finalize(secret_context_bytes, result)
