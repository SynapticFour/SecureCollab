# SPDX-License-Identifier: Apache-2.0
"""SecureCollab SDK

Local encryption, schema negotiation, and API client. The secret key never
leaves the institution machine. Uploads are JSON+base64 TenSEAL bundles — never
pickle, never `secret_context`.

## Install

From repo root:

```bash
pip install -e ./sdk
```

## Usage

```python
from securecollab import SecureCollabClient, generate_key_share
client = SecureCollabClient("http://localhost:8000", email="you@org.example")
algorithms = client.get_algorithms()
```

## CLI

```bash
export SECURECOLLAB_API_URL=http://localhost:8000
securecollab login --email you@org.example            # stores a token
securecollab generate-key --email you@org.example     # never replaces an existing key

# study creator
securecollab submit-key --study-id 1 --email you@org.example
# other institutions
securecollab join --study-id 1 --invite-code CODE --institution "Name" --email you@org.example

securecollab upload --csv data.csv --study-id 1 --email you@org.example
securecollab decrypt-share --study-id 1 --job-id 1 --email you@org.example   # authorize a result
securecollab finalize --job-id 1 --email you@org.example                     # creator only: decrypt it
securecollab verify-audit --study-id 1 --email you@org.example               # exit code 1 on anomalies
```

Keys, tokens and local logs are in `~/.securecollab` (`SECURECOLLAB_STATE_DIR`). For scripts, `SECURECOLLAB_PASSWORD`, `SECURECOLLAB_KEY_PASSWORD` and `SECURECOLLAB_TOKEN` replace the prompts and the stored token.

**Back up the creator's key.** Without it nobody can read the results of the study.

`python backend/sdk.py …` still works; it is a shim to this package.

HTTP calls send `Authorization: Bearer` after `POST /auth/login` and use a 120s timeout. Secret-key files are
Fernet-wrapped (PBKDF2); empty passwords and XOR fallbacks are refused.
"""
