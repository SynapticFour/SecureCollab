# Changelog

All notable changes to this project will be documented here.
Format based on [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Security

- **The Compose stacks listen on this computer only and make a signing key of their own.** They were open to the whole network and signed logins with the development key that stands in this repository, so anyone could sign in as anyone. `BIND_ADDRESS=0.0.0.0` opens them, `SECRET_KEY` sets a key. Everybody signs in again once.

### Added

- Encrypted counting (`counting/`): a Rust library, the program `counting` for key holders and organisers, and a package for browsers and Node.js. Not reviewed, not for real answers. What is missing: `docs/COUNTING.md`.
- Prototype with invented participants (`prototypes/peer-benchmark`), which runs on that library.

### Fixed: results

- **Subgroup and mask-group standard deviations were always 0, and the skewness was garbage**, for ordinary data such as blood pressure. The CKKS parameters left 20 bits for the sums. New parameters (217 bits, still 128-bit security), and the SDK refuses values that would not fit. **Keys and uploads made before must be created again.**
- Datasets with another column order were averaged across columns, for example age with cholesterol. Columns are now matched by name and must be named in the request.
- A file encrypted with another key was accepted and turned the joint result into noise. Uploads are now checked for key, row count and valid ciphertexts.
- `finalize` refuses a key that is not the one of the study.

### Fixed: workflow

- The SDK's command line did not start (two errors), and no SDK call sent a login token. `securecollab login` stores one.
- The backend image did not start, because it lacked the SDK. It is built from the repository root now: `docker build -f backend/Dockerfile .`. The codebase hash in the image covered the whole file system; it now covers the sources.
- New commands `submit-key`, `join` and `finalize`. Before, the study creator could not hand in a key, and a study without one used the key of the first institution that joined.
- `seed_demo` creates real encrypted data, and `demo_flow` takes it to the decrypted result.
- `decrypt.py` could not read the key file that `encrypt.py` wrote.
- A job that was running when the server stopped is open for approval again.

### Changed

- Correlation, regression, prevalence, survival and subgroup statistics work across several institutions, not only means.
- A computation needs data from `threshold_n` institutions.
- Every participant can fetch a released result; before only the requester could.
- `verify-audit` notices a confirmed upload that is missing from the trail, and exits with 1 on anomalies.
- The server does not start if the codebase hash cannot be computed. Before, audit entries said `unknown`.
- `generate-key` writes the public key to a file instead of printing 50 MB, and never replaces an existing key.
- The web pages no longer say that the private key exists nowhere, or that allowed algorithms are enforced cryptographically.
- CI builds the backend image and runs the demo in it.

### Changed

- Password + HMAC Bearer tokens (`POST /auth/register`, `/auth/login`). `X-User-Email` is not identity.
- Release shares verified as `SHA3-256(job_id|email|key_commitment)`; `dummy_share` rejected.
- Study join requires `invite_code`. Dataset column IDOR closed. Job requests require `allow_external_requests` unless owner.
- Alembic baseline (`0001_baseline`). Docker images run as non-root.
- Dependabot restored; security scans on PR; coverage includes `algorithms.py`.
- Uploads are JSON+base64 bundles. Pickle and `secret_context` are rejected.
- Study encryption key is the creator's public key (`key_source: creator_public_key`), not DKG.
- Result "shares" authorize release of the encrypted blob; they are not partial decrypts.
- SDK lives in `sdk/securecollab`; Fernet-only secret storage (no XOR, no empty password); HTTP timeout 30s.
- Config accepts both `DATABASE_URL`/`SECURECOLLAB_DATABASE_URL` and `UPLOAD_DIR`/`SECURECOLLAB_UPLOADS_DIR`.
- Run the API with `uvicorn app.main:app` (`backend/main.py` is a deprecation shim).

### Removed

- Server-side CKKS decrypt, pickle uploads, XOR key wrapping, silent zero results, fake `run_distribution` histograms.

## [0.1.0] — 2025-02-26

### Added

- HE core with TenSEAL CKKS scheme
- FastAPI backend with Study management
- Multi-party workflow (creator key + authorization shares; not DKG)
- Cryptographic commitments on every upload
- Hash-chained audit trail with codebase hash
- Client SDK with CLI interface
- Schema validation and synthetic dry-run
- Algorithms: descriptive statistics, correlation, group comparison, linear regression, survival analysis approximation
- OWASP security hardening
- Next.js frontend with Provider and Researcher dashboards
