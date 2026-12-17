# Engineering Decisions (ADR-lite)

Track important architectural and operational decisions here.

## Template

### YYYY-MM-DD - Decision title

- **Context:** Why this decision was needed.
- **Decision:** What was chosen.
- **Consequences:** Trade-offs, risks, and follow-up actions.

### 2026-12-17 - All three key holders confirm one list, two open it

- **Context:** Two of three key parts open a sum. If one confirmation by another key holder were enough, a dishonest one could confirm two lists and have both opened; their difference would be one participant's answers.
- **Decision:** The organiser closes a round by naming members and uploads. Each key holder confirms one list per round, and helps only if all three confirmed the same one. A missing key holder has to be named by a person, after trying to reach it.
- **Consequences:** A missing key holder costs a phone call. An organiser who closes wrongly cannot correct it once a key holder has confirmed. `counting/PROTOCOL.md` explains it, a test tries the attack.

### 2026-12-17 - Encrypted counting becomes a component of its own

- **Context:** The peer comparison prototype is useful beyond one topic, and applications should be able to build on it. The study backend (Python, CKKS, one key per creator) offers neither proofs of correct uploads nor shared keys.
- **Decision:** Keep counting in this repository as a separate Rust library with a browser package and a key holder tool. Everything that participants or key holders must trust is public; hosting, accounts and reports stay in the applications. ElGamal with proofs instead of OpenFHE, because OpenFHE has no proof that an upload is well formed.
- **Consequences:** A second language and release path. `elastic-elgamal` has not been audited, so a review is required before real answers. No protection against future quantum computers; uploads are deleted after the count. Steps: `docs/COUNTING.md`.

### 2026-08-15 - Replace header identity with signed tokens

- **Context:** Due diligence: `X-User-Email` was spoofable identity; release shares accepted arbitrary strings; UI claimed threshold decrypt.
- **Decision:** Password accounts + HMAC Bearer tokens. Join requires invite_code. Release share is SHA3(job_id|email|key_commitment). UI/docs aligned to creator-key + authorization shares.
- **Consequences:** Demo still has unverified email. Production must set SECRET_KEY and should disable open registration. SSO remains Phase 2.

- **Context:** Repositories had uneven governance and CI security posture.
- **Decision:** Standardize governance docs, quality gates, and security scanning workflows.
- **Consequences:** Better consistency and contributor trust; ongoing maintenance required to keep checks aligned with stack changes.
