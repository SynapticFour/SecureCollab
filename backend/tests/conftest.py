# SPDX-License-Identifier: Apache-2.0
"""pytest fixtures for backend tests.

Encrypted test files have tens of MB each, so database and uploads live in a
directory that is removed after the run. This must be set before the app is imported.
"""
import atexit
import os
import shutil
import tempfile

import pytest
from fastapi.testclient import TestClient

_state = tempfile.mkdtemp(prefix="securecollab-tests-")
atexit.register(shutil.rmtree, _state, ignore_errors=True)
for _prefix in ("SECURECOLLAB_", ""):
    os.environ[f"{_prefix}DATABASE_URL"] = f"sqlite:///{_state}/test.db"
os.environ["UPLOAD_DIR"] = f"{_state}/uploads"
os.environ["SECURECOLLAB_STATE_DIR"] = f"{_state}/sdk"

from app.database import create_db_and_tables  # noqa: E402
from app.main import app  # noqa: E402

create_db_and_tables()


@pytest.fixture
def client():
    """FastAPI test client."""
    return TestClient(app)
