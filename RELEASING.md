# Releasing

This repository follows Semantic Versioning (`MAJOR.MINOR.PATCH`).

## Release process

1. Ensure CI is green on `main`.
2. Update `CHANGELOG.md` with user-visible changes.
3. Create an annotated tag:
   - `git tag -a vX.Y.Z -m "vX.Y.Z"`
4. Push the tag:
   - `git push origin vX.Y.Z`
5. Verify GitHub release artifacts and notes.

## Encrypted counting

`counting/` has its own version. Set it in `counting/Cargo.toml` and `counting/wasm/package.json`, then
tag `counting-vX.Y.Z`. The workflow builds programs and package, and makes a draft release with hashes.
A person publishes it. "Run workflow" builds everything without a release.

## Versioning rules

- `MAJOR`: breaking API/behavior changes
- `MINOR`: backward-compatible features
- `PATCH`: backward-compatible fixes and maintenance

## Backport policy

Security fixes should be backported to actively maintained release lines where feasible.
