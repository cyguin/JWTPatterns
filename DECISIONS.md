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
