---
name: timebomb
description: "Scan a repository for expired or soon-expiring dates, JWTs, X.509 PEM certificates, hardcoded test years, and end-of-life CI runners or runtimes against the live UTC clock. Use whenever checking if a deadline, cert, token, deprecation window, or GitHub Actions runner/runtime has expired."
license: MIT
compatibility: "Python 3.12+ standard library only; offline; Linux, macOS, and Windows"
metadata:
  author: aymrnlac
  version: "0.1.0"
  repository: "https://github.com/aymrnlac/timebomb"
---

# timebomb

## Hard Rule: Never Judge Expiration From Memory

Never decide whether a date, certificate, JWT, deprecation deadline, or CI runner/runtime is expired using model memory or training cutoff.

Always run the bundled scanner first and quote its `CLOCK:` line verbatim in your answer:

```bash
python "${CLAUDE_SKILL_DIR}/scripts/timebomb.py" --ext-check .
```

If `CLAUDE_SKILL_DIR` is not set in the current environment, fall back to the repository-relative path `skills/timebomb/scripts/timebomb.py`.

## Workflow

1. Run `scripts/timebomb.py` on the requested files or directory (read-only; it never modifies files):
   - Default window is 90 days (`--within 90`). Pass `--within 30` or `--within 180` to tighten or widen the horizon.
   - Pass `--ext-check` whenever the repo has `.github/workflows/*.yml` or CI YAML files so runners (`runs-on`) and runtimes (`node-version`, `python-version`) are checked against the embedded EOL schedule.
   - Pass `--format json` (or `--json`) for structured output.
   - Pass `--today YYYY-MM-DD` only when reproducing a historical or future date on purpose.
2. Quote the exact `CLOCK: today is YYYY-MM-DD (UTC)` line from the script output before discussing any expiration status.
3. Prioritize findings in the order reported (sorted by `days_remaining`, most overdue first):
   - `EXPIRED` (exit code `1`): already past due relative to UTC today. Action required.
   - `WARN` (exit code `0`): expiring within `--within` days, or the embedded EOL table is older than 400 days.
   - `INFO` (exit code `0`): hardcoded `202x` date constructors in test files or future JWT `nbf` claims worth reviewing.
4. For `--ext-check` findings or a stale-table warning, consult `references/eol-sources.md` for the upstream schedule URLs and verify current EOL dates before recommending an upgrade target.

## What `scripts/timebomb.py` Detects

1. **Expiry-cued dates**: ISO (`YYYY-MM-DD`) and `DD Mon YYYY` dates within 120 characters of expiry wording (`expire`, `until`, `deprecated`, `remove after`, `sunset`, `valid through`, `deadline`, or task markers).
2. **JWT payloads**: Base64url-decoded `exp` and `nbf` UTC epoch timestamps from JWT-shaped strings (`eyJ...`). Never prints raw signatures.
3. **X.509 PEM certificates**: Pure-stdlib ASN.1 DER parsing of `-----BEGIN CERTIFICATE-----` blocks to read `TBSCertificate -> Validity -> notAfter` (`UTCTime` and `GeneralizedTime`).
4. **Hardcoded test dates**: Test files containing `new Date('202...')`, `datetime(2026, ...)`, or similar constructors (reported as `INFO` only).
5. **EOL CI runners and runtimes** (`--ext-check`): GitHub Actions `runs-on`, `node-version`, and `python-version` checked against an embedded table stamped with `TABLE_AS_OF`.

## Exit Codes

- `0`: No `EXPIRED` findings (clean, or only `WARN`/`INFO`).
- `1`: One or more `EXPIRED` findings detected.
- `2`: Invalid CLI arguments or missing target path.
