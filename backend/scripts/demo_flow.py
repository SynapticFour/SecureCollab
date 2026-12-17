# SPDX-License-Identifier: Apache-2.0
"""Take the seeded demo job to its result: approve, release, decrypt.

Plays both demo institutions against a running server. Run after seed_demo:
    python -m scripts.demo_flow [http://localhost:8000]
"""
from __future__ import annotations

import sys

from scripts.seed_demo import DEMO_CREATOR, DEMO_PARTICIPANT_EMAIL, DEMO_PASSWORD
from securecollab.audit import verify_audit_trail
from securecollab.http import api_get, api_login, api_post
from securecollab.ops import compute_decryption_share, finalize_job


def main() -> int:
    url = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
    institutions = (DEMO_CREATOR, DEMO_PARTICIPANT_EMAIL)
    for email in institutions:
        api_login(url, email, DEMO_PASSWORD)
    study = next(s for s in api_get(url, "/studies", email=DEMO_CREATOR) if s["name"] == "Demo Study")
    study_id = str(study["id"])
    protocol = api_get(url, f"/studies/{study_id}/protocol", email=DEMO_CREATOR)
    job_id = str(protocol["jobs"][0]["id"])
    for email in institutions:
        api_post(
            url, f"/studies/{study_id}/jobs/{job_id}/approve", {"institution_email": email}, email=email
        )
    for email in institutions:
        share = compute_decryption_share(study_id, job_id, email, url, password=DEMO_PASSWORD)
        if not share["share_submitted"]:
            print(share)
            return 1
    result = finalize_job(job_id, DEMO_CREATOR, url, DEMO_PASSWORD)
    trail = verify_audit_trail(study_id, url, DEMO_CREATOR)
    print(f"Mean of both institutions: {result['mean']} (expected 30.0)")
    print(f"Audit trail: {trail['total_entries']} entries, chain valid: {trail['chain_valid']}")
    return 0 if abs(result["mean"] - 30) < 0.001 and trail["chain_valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
