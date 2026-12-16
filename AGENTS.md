# Notes for AI agents

TCB strictness is a per-release choice, not a fixed rule: releases accept TCB status `uptodate` and, by default, `outofdate` too, because cloud hosts lag Intel's TCB updates.
Set it with the `allow_outofdate` workflow input (`--allow-outofdate` on `extract_tdx_policy_candidates.py`), depending on where the release runs.
`Revoked` and every other status are never allowed.
