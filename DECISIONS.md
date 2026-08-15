# DECISIONS

## 2026-08-14 — pin-python-lib-versions slice: STOP condition hit

**Slice:** `pin-python-lib-versions`

**Status:** STOPPED — requires Joe's review before proceeding.

---

### Finding

Both Python harness `requirements.txt` files use version ranges, not exact pins:

| Harness | File | Line | Value |
|---|---|---|---|
| `python-pyjwt` | `harnesses/python-pyjwt/requirements.txt` | 1 | `PyJWT>=2.0,<3.0` |
| `python-jose` | `harnesses/python-jose/requirements.txt` | 1 | `python-jose[cryptography]>=3.0,<4.0` |

### Why this matters

The slice's repair strategy — "parse the pinned version directly out of `requirements.txt`" — assumes each file contains an exact pin (`==x.y.z`). With a range spec, there is no single version value to parse; the actual installed version depends on when `pip install` ran and what was available in the index at that time.

Parsing a range and writing it into `matrix.json`'s `library_versions` block would be wrong: it would report a constraint, not the version actually used in the test run. That would make the provenance data meaningless.

### What the current `pip3 show` approach produces

The committed `matrix.json` currently records:

```json
"pyjwt": "2.13.0",
"python-jose": "3.5.0"
```

These are specific resolved versions, not ranges. They came from whatever was installed in the environment when the matrix was last generated. The fragility being fixed — `pip3 show` resolving the wrong env — still applies, but the fix cannot be "read from requirements.txt" while the files contain ranges.

### Decision needed from Joe

Choose one of the following before this slice can continue:

1. **Pin requirements.txt to exact versions** (`PyJWT==2.13.0`, `python-jose==3.5.0`) — enables the static-parse fix cleanly. Makes the harness environment reproducible as a side effect. Recommended.

2. **Use a lock file approach** — generate and commit `requirements-lock.txt` (or a `pip freeze` snapshot) alongside each harness and parse versions from there instead.

3. **Accept a different resolution strategy** — e.g., read versions from a separate committed `versions.json` manifest that is updated at harness-run time (not aggregation time), written by each Python test runner before it exits.

4. **Leave `pip3 show` in place for Python** — the Node/Go/.NET version resolution is already static-file-based; Python is the only outlier. If the aggregation machine is always the same as the harness machine (local dev only), the fragility may be acceptable until a CI environment is set up.

### What was NOT changed

- `runner/aggregate.js` — unchanged
- `harnesses/python-pyjwt/requirements.txt` — unchanged
- `harnesses/python-jose/requirements.txt` — unchanged
- `results/matrix.json` — unchanged

No files other than this one were modified by this stop.

---

## 2026-08-14 — pin-python-lib-versions slice: Resolution (Option 1)

**Slice:** `pin-python-lib-versions`

**Status:** RESUMED AND COMPLETED.

### Decision

Joe selected Option 1: pin both `requirements.txt` files to exact versions matching the values already committed in `results/matrix.json`.

**Tradeoff accepted:** future re-validation against a newer library version requires a deliberate manual bump in `requirements.txt`. This is intentional — a finding in the matrix is tied to a specific tested version and should not silently shift.

### Changes made

| File | Change |
|---|---|
| `harnesses/python-pyjwt/requirements.txt` | `PyJWT>=2.0,<3.0` → `PyJWT==2.13.0` |
| `harnesses/python-jose/requirements.txt` | `python-jose[cryptography]>=3.0,<4.0` → `python-jose[cryptography]==3.5.0` |
| `runner/aggregate.js` | Removed `execSync`/`pip3 show` call; replaced `readPyVersion` with a static parser that reads the `==x.y.z` pin directly from the harness `requirements.txt` |

### Invariants verified

- `results/matrix.json` `library_versions.pyjwt` and `library_versions["python-jose"]` unchanged (`2.13.0` and `3.5.0`)
- `aggregate.js` no longer imports or calls `execSync`; no subprocess fork for Python version resolution
- Negative test: `aggregate.js` succeeds with `pip3` absent from PATH

---

## 2026-08-14 — pin-pyjwt-cryptography-dep slice: STOP condition hit

**Slice:** `pin-pyjwt-cryptography-dep`

**Status:** STOPPED — requires Joe's review before proceeding.

---

### Finding

`harnesses/python-pyjwt/requirements.txt` has an unpinned range on `cryptography`, the backend PyJWT delegates actual signature verification to:

```
cryptography>=3.0
```

This was `>=3.0` from the initial commit (`3d3a59d`) and was not touched by the `pin-python-lib-versions` slice (out of scope at the time).

### Why this matters

`cryptography` is not one of the 8 libraries under test and has no entry in `matrix.json`, but it implements the RS256/EC signature operations PyJWT calls into for several test variants (notably `01_alg_confusion`, `04_jwk_injection`, `06_empty_signature`). A version change in `cryptography` that alters signature-handling behavior would silently change SAFE/VULNERABLE outcomes with no indication in the recorded findings.

### No historical version is findable

Exhaustive search across all available sources:

| Source | Result |
|---|---|
| `git log -- harnesses/python-pyjwt/requirements.txt` | Range `>=3.0` from initial commit; never pinned |
| `results/tmp/python-pyjwt/*.json` (9 files) | No version metadata — only `result`, `note`, `reproducer` fields |
| `DECISIONS.md`, `README.md`, `SILENT_CONTRACTS*.md` | No `cryptography` version mentioned |
| Lock files / pip freeze snapshots | None exist anywhere in the repo |
| CI artifacts | No CI configured; no artifact store |
| Git stash | Empty |

Only 5 commits in repo history; none reference a `cryptography` version. Currently installed on this machine is `48.0.0`, but there is no ground truth that this matches the version installed when the original findings were generated.

### Decision needed from Joe

The slice task requires an exact historical version. Because none is findable, the following options are available:

1. **Accept "pin to current" (`cryptography==44.0.0` or whichever resolves today)** — with the explicit acknowledgment that this may not match the original test run environment. The installed version (`48.0.0`) is a realistic upper bound; the actual version used is unknown. Re-run of the full harness should be considered to re-validate findings against the pinned version.

2. **Accept the range as-is for `cryptography`** — on the grounds that `cryptography` is an implementation dependency (not under test), its API for the operations PyJWT uses has been stable across major versions, and the risk of a silent confound is low in practice. Document this explicitly in README.md.

3. **Pin to current and immediately re-run the full harness** — `runner/run-all.sh` on this machine establishes a new ground truth: findings + known `cryptography` version, committed together. This is the most defensible option but requires running the full suite.

4. **Add a `pip freeze` step to `runner/run-all.sh`** — capture the full installed environment at harness-run time into a committed `results/python-pyjwt-freeze.txt` artifact, then parse that in future slices. Fixes the provenance gap for all future runs without needing a historical pin.

### What was NOT changed

- `harnesses/python-pyjwt/requirements.txt` — unchanged
- All other files — unchanged

No files other than this one were modified by this stop.

---

## 2026-08-14 — pin-pyjwt-cryptography-dep slice: Resolution (Option 3 + 4)

**Slice:** `pin-pyjwt-cryptography-dep`

**Status:** COMPLETED.

### Decision

Joe selected Option 3 + Option 4 combined:

1. Pin `cryptography` to the currently installed version (`48.0.0`) and re-run the full harness to establish new ground truth, committing findings and pin together. Matches the revalidation pattern used in PSCMSPatterns (findings revalidated against .NET 8.0.10).
2. Capture the full installed Python environment (`pip freeze`) at harness-run time going forward, so this provenance gap can't recur on future research series reusing this pipeline (Bouncy Castle/OpenSSL planned).

### Changes made

| File | Change |
|---|---|
| `harnesses/python-pyjwt/requirements.txt` | `cryptography>=3.0` → `cryptography==48.0.0` |
| `runner/run-all.sh` | Added `pip3 freeze > results/python-pyjwt-pip-freeze.txt` after the pyjwt pytest run, and `pip3 freeze > results/python-jose-pip-freeze.txt` after the python-jose pytest run |
| `results/python-pyjwt-pip-freeze.txt` | New committed artifact — full installed env at harness-run time (contains `cryptography==48.0.0`, `PyJWT==2.13.0`, `pytest==8.4.2`) |
| `results/python-jose-pip-freeze.txt` | New committed artifact — full installed env at harness-run time |

Note: pip-freeze files live in `results/` (not `results/tmp/`, which is gitignored) so they are actually committable — confirmed with Joe during the slice.

### Revalidation result

Pinned `cryptography==48.0.0`, reinstalled in a clean venv, ran the full `python-pyjwt` harness (all 9 variants). All 9 variants passed and produced **byte-identical result JSON** versus the pre-pin baseline. The committed `results/matrix.json` `pyjwt` entries are unchanged (all SAFE). No STOP condition triggered — pinning `cryptography` to `48.0.0` does not change any finding.

Full `runner/run-all.sh` executed clean: Node (3 harnesses), Python (both), Go (both) all pass. The `.NET` harness produced ERROR entries on this machine only because the `dotnet` CLI is not installed here — an environment limitation, not a result change; committed `matrix.json` retains the original .NET findings.

### Future provenance

`pip freeze` capture is now part of `run-all.sh` for both Python harnesses. Future runs will record the exact installed environment alongside findings. `runner/aggregate.js` does not consume the freeze files yet — that remains a separate future slice per the task's Non-Scope.

Note (2026-08-14): `run-all.sh` has no venv isolation, so each freeze file captures the entire shared Python environment at harness-run time, not just that harness's declared deps — both files are therefore byte-identical. This is expected and not a bug. Per-harness dep isolation is future scope if the Bouncy Castle/OpenSSL series needs it; not added in this slice.
