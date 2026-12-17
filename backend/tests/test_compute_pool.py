# SPDX-License-Identifier: Apache-2.0
"""The HE slot must be free again after a successful job."""
from app.config import settings
from app.services.compute_pool import run_he


def test_successful_jobs_release_the_slot():
    calls = settings.max_concurrent_computations + 1
    for _ in range(calls):
        assert run_he(lambda: 1, timeout=5) == 1
