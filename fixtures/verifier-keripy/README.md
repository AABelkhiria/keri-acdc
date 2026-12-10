# Credential verification reference vectors (keripy)

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/keripy.git`
- Commit: `4ce4cc79e06653f77342be1bf604086b89b1f090` (release `1.3.6`, the latest KERI v1 release)
- Generated: 2026-12-10
- Sources: `src/keri/core/scheming.py` (`Schemer`), `src/keri/vdr/verifying.py` (`Verifier`) and
  `src/keri/vc/proving.py` (`credential`)

## Generation

keripy is pinned in `tools/keripy-vectors/pyproject.toml` and `uv.lock`. From the repository root:

```bash
uv sync --locked --project tools/keripy-vectors
uv run --project tools/keripy-vectors python tools/keripy-vectors/verifier_keripy.py --write   # regenerate
uv run --project tools/keripy-vectors python tools/keripy-vectors/verifier_keripy.py --check   # verify determinism
```

Set `DYLD_LIBRARY_PATH` to your libsodium location if pysodium cannot find it.

## Contents

keripy runs unmodified, with its clock pinned. Each record holds `Accepted` or the error raised.

- `schemas` (7): bytes given to `Schemer(raw=...)`.
- `validations` (11): JSON given to `Schemer.verify` of the first schema.
- `verifier` (22 steps): credentials offered to one `Verifier.processCredential`, each with what
  keripy knew when asked: credential statuses, credentials saved and schemas held.
