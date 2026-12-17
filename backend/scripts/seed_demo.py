# SPDX-License-Identifier: Apache-2.0
"""
Seed demo data: one study, two participants, protocol, schema submissions,
synthetic dry-runs, activation, optional study dataset, one pending job.
Run from backend dir: python -m scripts.seed_demo (or python scripts/seed_demo.py with PYTHONPATH=.).
"""
from __future__ import annotations

import json
import os
import secrets
import uuid
from pathlib import Path

# Ensure app is importable when run as script
import sys
if __name__ == "__main__" and (sys.path[0] or ".") != ".":
    pass  # assume already in path when run via python -m
try:
    from app.config import settings
    from app.core.security import sha3_256_hex
    from app.core.timeutils import audit_timestamp, utc_now
    from app.database import Session, create_db_and_tables, engine
    from app.models import (
        Job,
        ProtocolColumn,
        SchemaSubmission,
        Study,
        StudyDataset,
        StudyParticipant,
        StudyProtocol,
        SyntheticSubmission,
    )
    from app.services.audit_service import write_audit_log
    from app.services import bundle as _bundle  # noqa: F401  makes the SDK importable
    from app.services.schema_service import check_schema_compatibility, protocol_payload_for_hash
    from securecollab.crypto import (
        encrypt_csv_with_public_context,
        generate_key_share,
        load_secret_key,
        public_key_path,
    )
except ImportError as e:
    print("Import error (run from backend with PYTHONPATH=. or: python -m scripts.seed_demo):", e)
    raise

DEMO_CREATOR = "demo@test.com"
DEMO_CREATOR_NAME = "Demo Hospital A"
DEMO_PARTICIPANT_EMAIL = "participant@test.com"
DEMO_PARTICIPANT_NAME = "Demo Hospital B"
DEMO_STUDY_NAME = "Demo Study"
DEMO_STUDY_DESC = "Pre-seeded demo study for pilots and showcases."
DEMO_PASSWORD = os.environ.get("SECURECOLLAB_DEMO_PASSWORD", "demo-pass-change-me")
REQUIRED_COLUMNS = [
    {"name": "value", "aliases": [], "data_type": "float", "required": True},
    {"name": "id", "aliases": ["subject_id"], "data_type": "float", "required": True},
]


# The columns stand in a different order on purpose: they are matched by name.
DEMO_DATA = {
    DEMO_CREATOR: "value,id\n10,1\n20,2\n30,3\n",
    DEMO_PARTICIPANT_EMAIL: "id,value\n4,40\n5,50\n",
}


def _demo_key(email: str) -> tuple[bytes, str]:
    """Public context and commitment of a demo institution. Reuses an existing key."""
    if not public_key_path(email).exists():
        generate_key_share(email, DEMO_PASSWORD)
    return public_key_path(email).read_bytes(), sha3_256_hex(load_secret_key(email, DEMO_PASSWORD))


def _ensure_upload_dirs(study_id: int) -> Path:
    study_dir = settings.studies_upload_dir_path / str(study_id)
    study_dir.mkdir(parents=True, exist_ok=True)
    return study_dir


def run_seed() -> dict:
    """Create demo study, participants, protocol, schemas, synthetic data, activate, add job. Idempotent by study name."""
    create_db_and_tables()
    settings.upload_dir_path.mkdir(parents=True, exist_ok=True)
    settings.studies_upload_dir_path.mkdir(parents=True, exist_ok=True)
    from app.services.user_service import ensure_user

    ensure_user(DEMO_CREATOR, DEMO_PASSWORD)
    ensure_user(DEMO_PARTICIPANT_EMAIL, DEMO_PASSWORD)
    with Session(engine) as session:
        from sqlmodel import select
        existing = list(session.exec(select(Study).where(Study.name == DEMO_STUDY_NAME)))
        if existing:
            study = existing[0]
            return {"message": "Demo study already exists", "study_id": study.id}

        # The demo plays both institutions, so their secret keys land in the SDK state
        # directory here. In a real study each stays with its institution.
        public_ctx, creator_commit = _demo_key(DEMO_CREATOR)
        _, participant_commit = _demo_key(DEMO_PARTICIPANT_EMAIL)

        # 1) Study + creator participant
        protocol_json = json.dumps({
            "allowed_algorithms": ["mean", "descriptive_statistics"],
            "column_definitions": REQUIRED_COLUMNS,
        })
        study = Study(
            name=DEMO_STUDY_NAME,
            description=DEMO_STUDY_DESC,
            protocol=protocol_json,
            status="draft",
            threshold_n=2,
            threshold_t=2,
            created_by=DEMO_CREATOR,
            invite_code=secrets.token_urlsafe(16),
        )
        session.add(study)
        session.commit()
        session.refresh(study)
        study_id = study.id

        part1 = StudyParticipant(
            study_id=study_id,
            institution_name=DEMO_CREATOR_NAME,
            institution_email=DEMO_CREATOR,
            key_commitment=creator_commit,
            key_share_committed_at=utc_now(),
        )
        session.add(part1)
        session.commit()

        write_audit_log(
            session, study_id, "study_created", DEMO_CREATOR,
            {"study_id": study_id, "name": DEMO_STUDY_NAME, "threshold_n": 2, "threshold_t": 2},
        )
        session.commit()

        # 2) Protocol create + finalize
        payload_str = protocol_payload_for_hash(REQUIRED_COLUMNS, 1, "exclude")
        protocol_hash = sha3_256_hex(payload_str)
        sp = StudyProtocol(
            study_id=study_id,
            protocol_version="1.0",
            required_columns=json.dumps(REQUIRED_COLUMNS),
            minimum_rows=1,
            missing_value_strategy="exclude",
            protocol_hash=protocol_hash,
            status="draft",
        )
        session.add(sp)
        session.commit()
        session.refresh(sp)
        for c in REQUIRED_COLUMNS:
            pc = ProtocolColumn(
                protocol_id=sp.id,
                column_name=c.get("name", ""),
                aliases=json.dumps(c.get("aliases") or []),
                data_type=c.get("data_type", "float"),
                required=c.get("required", True),
            )
            session.add(pc)
        write_audit_log(session, study_id, "protocol_created", DEMO_CREATOR, {"protocol_hash": protocol_hash})
        session.commit()

        sp.status = "finalized"
        sp.finalized_at = utc_now()
        session.add(sp)
        write_audit_log(session, study_id, "protocol_finalized", DEMO_CREATOR, {"protocol_hash": protocol_hash})
        session.commit()

        # 3) Second participant
        part2 = StudyParticipant(
            study_id=study_id,
            institution_name=DEMO_PARTICIPANT_NAME,
            institution_email=DEMO_PARTICIPANT_EMAIL,
            key_commitment=participant_commit,
            key_share_committed_at=utc_now(),
        )
        session.add(part2)
        session.commit()
        write_audit_log(
            session, study_id, "participant_joined", DEMO_PARTICIPANT_EMAIL,
            {"institution": DEMO_PARTICIPANT_NAME, "total_participants": 2},
        )
        session.commit()

        # 4) Schema submissions (both compatible)
        local_schema = {"columns": [{"name": "value", "type": "float"}, {"name": "id", "type": "float"}]}
        mapping = {"value": "value", "id": "id"}
        for email in (DEMO_CREATOR, DEMO_PARTICIPANT_EMAIL):
            result = check_schema_compatibility(REQUIRED_COLUMNS, local_schema, mapping)
            mapping_json = json.dumps(mapping, sort_keys=True)
            sig = sha3_256_hex(mapping_json, protocol_hash, email)
            sub = SchemaSubmission(
                study_id=study_id,
                institution_email=email,
                submitted_schema=json.dumps(local_schema),
                mapping=mapping_json,
                fingerprint=json.dumps({}),
                compatibility_result=json.dumps(result),
                institution_signature=sig,
                signed_at=utc_now(),
            )
            session.add(sub)
            write_audit_log(
                session, study_id, "schema_submitted", email,
                {"compatible": result["compatible"], "issue_count": len(result.get("issues", []))},
            )
        session.commit()

        # 5) Synthetic dry-run CSVs
        study_dir = _ensure_upload_dirs(study_id)
        for email in (DEMO_CREATOR, DEMO_PARTICIPANT_EMAIL):
            path = study_dir / f"synthetic_{uuid.uuid4().hex}.csv"
            path.write_text("value,id\n1.0,1\n2.0,2\n", encoding="utf-8")
            syn = SyntheticSubmission(
                study_id=study_id,
                institution_email=email,
                file_path=str(path),
                validation_result=json.dumps({"schema_valid": True, "issues": [], "algorithms_tested": []}),
            )
            session.add(syn)
            write_audit_log(session, study_id, "dry_run_completed", email, {"schema_valid": True})
        session.commit()

        # 6) Activate study
        study.status = "active"
        (study_dir / "study_public.ctx").write_bytes(public_ctx)
        study.public_key_fingerprint = sha3_256_hex(public_ctx)
        study.updated_at = utc_now()
        session.add(study)
        schema_subs = list(session.exec(select(SchemaSubmission).where(SchemaSubmission.study_id == study_id)))
        write_audit_log(
            session, study_id, "study_activated", "system",
            {
                "protocol_hash": protocol_hash,
                "participant_count": 2,
                "schema_attestations": [s.institution_signature for s in schema_subs],
                "key_source": "creator_public_key",
            },
        )
        session.commit()

        # 7) One encrypted dataset per institution
        for email, csv_text in DEMO_DATA.items():
            csv_path = study_dir / "demo.csv"
            csv_path.write_text(csv_text, encoding="utf-8")
            blob, columns, _ = encrypt_csv_with_public_context(csv_path, public_ctx)
            csv_path.unlink()
            bin_path = study_dir / f"{uuid.uuid4().hex}.bin"
            bin_path.write_bytes(blob)
            commitment_hash = sha3_256_hex(
                blob, study.public_key_fingerprint, audit_timestamp(utc_now()), email
            )
            session.add(StudyDataset(
                study_id=study_id,
                dataset_name="demo_dataset",
                institution_email=email,
                file_path=str(bin_path),
                commitment_hash=commitment_hash,
                columns=json.dumps(columns),
                committed_at=utc_now(),
            ))
            write_audit_log(
                session, study_id, "dataset_uploaded", email,
                {"commitment_hash": commitment_hash, "dataset_name": "demo_dataset", "size_bytes": len(blob)},
            )
        session.commit()

        # 8) One pending job (requester is a participant)
        job = Job(
            study_id=study_id,
            dataset_id=None,
            requester_email=DEMO_CREATOR,
            algorithm="mean",
            computation_type="mean",
            selected_columns=json.dumps(["value"]),
            parameters=json.dumps({}),
            status="pending_approval",
        )
        session.add(job)
        session.commit()
        write_audit_log(
            session, study_id, "computation_requested", DEMO_CREATOR,
            {"job_id": job.id, "algorithm": "mean", "selected_columns": ["value"]},
        )
        session.commit()

    # The password is not returned or printed; it is DEMO_PASSWORD (env SECURECOLLAB_DEMO_PASSWORD).
    return {"message": "Demo seed completed", "study_id": study_id, "demo_login": DEMO_CREATOR}


if __name__ == "__main__":
    result = run_seed()
    print(result)
