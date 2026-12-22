# timebomb

AI coding assistants are terrible at knowing what day it is. Ask whether a certificate, JWT token, comment deadline, or GitHub Actions runner is expired, and they often guess from their training date instead of today's clock.

`timebomb` fixes that with one rule: check the real UTC system clock first, print `CLOCK: today is YYYY-MM-DD (UTC)`, and scan your repo for anything already expired or about to expire.

Works as a **Claude Code skill** or a standalone zero-dependency Python 3.12+ CLI.

## Video walkthrough

Watch the 48-second toolkit explainer (`timebomb` appears at `0:36`):

https://github.com/user-attachments/assets/3174f9c0-a9b6-4846-af2a-9958787c93bb

## Install in Claude Code

```bash
# Option 1: Skills CLI
npx skills add aymrnlac/timebomb
```

```text
# Option 2: Inside Claude Code
/plugin marketplace add aymrnlac/timebomb
/plugin install timebomb@timebomb
```

```bash
# Option 3: Manual copy
git clone https://github.com/aymrnlac/timebomb.git
cp -r timebomb/skills/timebomb ~/.claude/skills/timebomb
```

## Try it on the bundled examples

Requires Python 3.12+ (standard library only, offline, read-only):

```bash
python skills/timebomb/scripts/timebomb.py --today 2026-12-15 --ext-check examples
```

Output:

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

Leave off `--today` when scanning your own repo so it uses today's real UTC date.

## What it scans for

- **Expiring comments and deadlines:** Dates like `2026-11-01` or `01 Nov 2026` near words like `expire`, `remove after`, `deprecated`, `sunset`, or `valid through`.
- **JWT tokens in fixtures or config:** Decodes the payload to read `exp` and `nbf` timestamps without printing secret signatures.
- **PEM SSL certificates:** Parses the `notAfter` expiry date straight from `-----BEGIN CERTIFICATE-----` blocks using pure Python stdlib.
- **Hardcoded years in tests:** Flags test files with `new Date('...')` or `datetime(2026, ...)` as `INFO` so you notice tests that might break next year.
- **End-of-life CI runners and runtimes (`--ext-check`):** Flags old `ubuntu-20.04`, Node, and Python versions against an offline EOL table (which warns you if the table itself is more than 400 days old; see [eol-sources.md](skills/timebomb/references/eol-sources.md)).

## Options and exit codes

```text
python skills/timebomb/scripts/timebomb.py [--today YYYY-MM-DD] [--within DAYS] [--ext-check] [--format text|json] [PATH ...]
```

- `--within DAYS`: warn about items expiring within this many days (default `90`).
- `--ext-check`: also check GitHub Actions runner and runtime versions.
- `--format json` (or `--json`): machine-readable output.
- Exit codes: `0` nothing expired, `1` at least one expired item found, `2` bad arguments or missing path.

## Running the tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT. See [LICENSE](LICENSE).
