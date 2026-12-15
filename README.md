# timebomb

A zero-dependency Claude Code Agent Skill and Python 3.12+ CLI that scans repositories for expired or soon-expiring dates, JWTs, X.509 PEM certificates, hardcoded test years, and end-of-life CI runners/runtimes against the authoritative live UTC clock.

LLMs routinely misjudge whether a date, certificate, deprecation window, or GitHub Actions runner is expired because they anchor on training cutoffs instead of wall-clock time. `timebomb` enforces one rule: run the scanner first, quote its `CLOCK:` line verbatim, and act on deterministic evidence.

## Install

### 1. Skills CLI (`npx skills`)

```bash
npx skills add aymrnlac/timebomb
```

### 2. Claude Code Plugin Marketplace

```text
/plugin marketplace add aymrnlac/timebomb
/plugin install timebomb@timebomb
```

### 3. Manual Copy

```bash
git clone https://github.com/aymrnlac/timebomb.git
cp -r timebomb/skills/timebomb ~/.claude/skills/timebomb
```

## Quick Start

Run the scanner directly (Python 3.12+ standard library only, offline, read-only):

```bash
python skills/timebomb/scripts/timebomb.py --today 2026-12-15 --ext-check examples
```

Verified output on `examples/`:

```text
CLOCK: today is 2026-12-15 (UTC)
[EXPIRED]   -609d  eol-runner           examples/legacy-ci.yml:9  GitHub Actions runner 'ubuntu-20.04' EOL=2025-04-15 (EOL 609d ago)
[EXPIRED]   -348d  jwt-exp              examples/dummy_jwt.json:3  JWT (alg=none) exp=2026-01-01 (expired 348d ago)
[EXPIRED]   -229d  eol-runtime          examples/legacy-ci.yml:14  Node.js 20 (line 20.x) EOL=2026-04-30 (EOL 229d ago)
[EXPIRED]    -45d  eol-runtime          examples/legacy-ci.yml:17  Python 3.10 (branch 3.10) EOL=2026-10-31 (EOL 45d ago)
[EXPIRED]    -44d  date-cue             examples/feature_flags.py:3  Date 01 Nov 2026 near cue 'remove after' (expired 44d ago)
[WARN   ]    +31d  date-cue             examples/feature_flags.py:6  Date 2027-01-15 near cue 'valid through' (expires in 31d)
SUMMARY: 5 expired, 1 warning(s), 0 info (6 total)
```

## What It Detects

1. **Expiry-cued dates**: ISO (`YYYY-MM-DD`) and `DD Mon YYYY` dates within 120 characters of expiry cues (`expire`, `until`, `deprecated`, `remove after`, `sunset`, `valid through`, `deadline`, and common task markers).
2. **JWT claims**: Decodes base64url payloads of JWT-shaped strings (`eyJ...`) to inspect `exp` and `nbf` UTC epoch timestamps without echoing raw signatures.
3. **X.509 PEM certificates**: Pure-stdlib ASN.1 DER parser for `-----BEGIN CERTIFICATE-----` blocks reading `TBSCertificate -> Validity -> notAfter` (`UTCTime` and `GeneralizedTime`).
4. **Hardcoded test years**: Test files with hardcoded `202x` date constructors (`new Date('...')`, `datetime(2026, ...)`, etc.), reported as `INFO` only.
5. **EOL CI runners and runtimes (`--ext-check`)**: GitHub Actions `runs-on`, `node-version`, and `python-version` checked against an embedded offline EOL table stamped with `TABLE_AS_OF = "2026-12-15"` that self-warns when older than 400 days (see [eol-sources.md](skills/timebomb/references/eol-sources.md)).

## CLI Options & Exit Codes

```text
usage: timebomb.py [--today YYYY-MM-DD] [--within DAYS] [--ext-check]
                   [--format text|json | --json] [PATH ...]
```

- `--today YYYY-MM-DD`: override UTC today for deterministic testing or historical replay.
- `--within DAYS`: warn on items expiring within `DAYS` (default `90`).
- `--ext-check`: enable GitHub Actions runner/runtime EOL checks and table staleness check.
- `--format text|json` (or `--json`): text or machine-readable JSON output (both include the authoritative `CLOCK:` line).
- Exit codes: `0` no expired items (clean, or only `WARN`/`INFO`); `1` at least one `EXPIRED` finding; `2` invalid CLI usage or missing path.

## Development

```bash
python -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
