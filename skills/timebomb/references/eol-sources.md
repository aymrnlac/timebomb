# Embedded EOL Schedule Sources

`scripts/timebomb.py` embeds a compact, offline end-of-life (EOL) lookup table used when `--ext-check` is passed. Keeping the table offline preserves zero-dependency, deterministic execution.

## Upstream Sources

- **GitHub Actions hosted runners (`runs-on`)**: `https://github.com/actions/runner-images` (image brownout and removal announcements for `ubuntu-*`, `macos-*`, and `windows-*`).
- **Node.js releases (`node-version`)**: `https://github.com/nodejs/Release` (Official Release Working Group EOL dates for major release lines).
- **CPython releases (`python-version`)**: `https://devguide.python.org/versions/` (Python Developer's Guide end-of-life schedule by `major.minor` branch).

## Table Staleness Self-Check (`TABLE_AS_OF`)

Because EOL dates change over time and new versions enter maintenance or retirement, `scripts/timebomb.py` stamps the embedded table with:

```python
TABLE_AS_OF = "2026-12-15"
STALE_AFTER_DAYS = 400
```

Whenever `--ext-check` runs and `(today - TABLE_AS_OF).days > 400`, the scanner emits a `WARN` finding (`eol-table-stale`). When you see that warning:

1. Do not trust the embedded table as exhaustive for newer runtimes or runners.
2. Check the upstream links above for current EOL dates.
3. Update the table and `TABLE_AS_OF` in `scripts/timebomb.py` if maintaining the skill.
