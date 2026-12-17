# Roadmap

Planned production-oriented features. Current state is Phase 1 (hobby / proof of concept).

## Phase 1 (current)

- HE core with TenSEAL (CKKS), FastAPI backend, study management
- **Creator public key** (not DKG). Release authorizations counted to t-of-n; shares are SHA3 commitments, not partial decrypts
- Password + HMAC token auth (email not verified)
- Cryptographic commitments, hash-chained audit trail
- Client SDK, web UI, multi-party workflow
- Algorithm set: descriptive statistics, correlation, group comparison, linear regression, multi-group, logistic approx, correlation matrix, survival totals, prevalence/risk, federated mean, subgroup analysis. `distribution` is not offered: CKKS cannot bin by value.

## Phase 2 (on interest)

- Full threshold decryption; blockchain anchoring of audit trail (Polygon)
- External security audit; confidential computing (TEE)
- PostgreSQL, Azure/AMD SEV-SNP; Vorbereitung auf DSGVO/HIPAA-Anforderungen (formale Compliance hängt von Deployment, Verträgen und Prozessen ab)
- Federated mode (data never leaves institution)

### Encrypted counting (separate track)

Comparing answers that nobody can read, with proofs and three key holders: [counting/](counting/).
Library, browser package and key holder program work with invented participants. Next are an
independent review and taking part without a name: [docs/COUNTING.md](docs/COUNTING.md).

## Phase 3 (if validated)

- Genomics use cases; federated compute nodes; marketplace; white-label

Details: see [DOCUMENTATION.md](DOCUMENTATION.md#roadmap).
