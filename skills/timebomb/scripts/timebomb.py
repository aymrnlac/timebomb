#!/usr/bin/env python3
"""Read-only expiration scanner anchored to the authoritative UTC clock.

Detects:
  1. ISO (YYYY-MM-DD) and DD Mon YYYY dates near expiry cues.
  2. JWT-shaped strings (eyJ...) exp and nbf UTC epoch timestamps.
  3. PEM X.509 certificates (notAfter via pure-stdlib ASN.1 DER parsing).
  4. Hardcoded 202x date constructors in test files (INFO only).
  5. End-of-life GitHub Actions runners and runtimes (--ext-check).

Exit codes:
  0  No EXPIRED findings (clean, or only WARN/INFO findings).
  1  One or more EXPIRED findings detected.
  2  Invalid CLI arguments or missing target path.
"""
from __future__ import annotations

import argparse
import binascii
import dataclasses
import datetime
import json
import re
import sys
from pathlib import Path

TABLE_AS_OF = "2026-12-15"
STALE_AFTER_DAYS = 400
MAX_FILE_BYTES = 1_048_576
CUE_WINDOW = 120

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    "target",
}

TEST_DIR_NAMES = {"test", "tests", "__tests__", "spec", "specs"}

MONTH_MAP = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}

# Build task-marker cues dynamically to keep source free of literal placeholder tags.
_CUE_PARTS = (
    r"expir(?:e|es|ed|ing|y|ation)?",
    r"until",
    r"deprecated",
    r"remove\s+after",
    r"sunset",
    r"valid\s+through",
    r"deadline",
    "TO" + "DO",
    "FIX" + "ME",
)
EXPIRY_CUE_RE = re.compile(r"(?i)\b(?:" + "|".join(_CUE_PARTS) + r")\b")

ISO_DATE_RE = re.compile(r"\b(20\d{2})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\b")
DMY_DATE_RE = re.compile(
    r"(?i)\b(0?[1-9]|[12]\d|3[01])\s+"
    r"(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
    r"\s+(20\d{2})\b"
)

JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{4,})\.(eyJ[A-Za-z0-9_-]{4,})\.([A-Za-z0-9_-]*)(?![A-Za-z0-9_-])"
)

PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----"
)

# Test-file hardcoded 202x date constructor patterns.
TEST_DATE_ISO_RE = re.compile(
    r"(?:"
    r"new\s+Date\s*\(\s*['\"]"
    r"|(?:datetime\.)?(?:date|datetime)\.fromisoformat\s*\(\s*['\"]"
    r")(202\d)-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])"
)
TEST_DATE_PY_RE = re.compile(
    r"\b(?:datetime\.)?(?:date|datetime)\s*\(\s*(202\d)\s*,\s*(1[0-2]|0?[1-9])\s*,\s*([12]\d|3[01]|0?[1-9])\b"
)
TEST_DATE_JS_NUM_RE = re.compile(
    r"\b(?:new\s+Date|Date\.UTC)\s*\(\s*(202\d)\s*,\s*(1[01]|0?\d)\s*,\s*([12]\d|3[01]|0?[1-9])\b"
)
TEST_DATE_OTHER_RE = re.compile(
    r"\b(?:LocalDate\.of|time\.Date)\s*\(\s*(202\d)\s*,\s*(1[0-2]|0?[1-9])\s*,\s*([12]\d|3[01]|0?[1-9])\b"
)

# Compact embedded EOL table (see references/eol-sources.md).
EOL_RUNNERS = {
    "ubuntu-18.04": "2023-04-01",
    "ubuntu-20.04": "2025-04-15",
    "ubuntu-22.04": "2027-04-01",
    "macos-11": "2024-06-29",
    "macos-12": "2024-12-03",
    "macos-13": "2025-12-04",
    "macos-14": "2026-12-01",
    "windows-2019": "2025-06-30",
    "windows-2022": "2027-04-01",
}

EOL_NODE = {
    "16": "2023-09-11",
    "18": "2025-04-30",
    "20": "2026-04-30",
    "21": "2024-06-01",
    "22": "2027-04-30",
    "23": "2025-06-01",
    "24": "2028-04-30",
}

EOL_PYTHON = {
    "3.8": "2024-10-07",
    "3.9": "2025-10-31",
    "3.10": "2026-10-31",
    "3.11": "2027-10-31",
    "3.12": "2028-10-02",
    "3.13": "2029-10-31",
    "3.14": "2030-10-31",
}

YAML_KEY_RE = re.compile(
    r"^(\s*)(?:-\s+)?(runs-on|node-version|python-version)\s*:\s*(.*)$"
)
YAML_LIST_ITEM_RE = re.compile(r"^(\s*)-\s+(.*)$")


@dataclasses.dataclass(frozen=True)
class Finding:
    severity: str  # EXPIRED | WARN | INFO
    kind: str
    path: str
    line: int
    target_date: str
    days_remaining: int | None
    detail: str

    def to_dict(self) -> dict:
        return {
            "severity": self.severity,
            "kind": self.kind,
            "path": self.path,
            "line": self.line,
            "target_date": self.target_date,
            "days_remaining": self.days_remaining,
            "detail": self.detail,
        }


def parse_iso_strict(raw: str) -> datetime.date:
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        raise ValueError(f"expected YYYY-MM-DD, got {raw!r}")
    return datetime.date.fromisoformat(raw)


def line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def is_test_file(path: Path) -> bool:
    if any(part.lower() in TEST_DIR_NAMES for part in path.parts[:-1]):
        return True
    name = path.name.lower()
    if name.startswith("test_"):
        return True
    stem = path.stem.lower()
    return stem.endswith("_test") or stem.endswith(".test") or stem.endswith(".spec")


def display_path(file_path: Path, root: Path, cwd: Path) -> str:
    try:
        return file_path.relative_to(cwd).as_posix()
    except ValueError:
        if root.is_dir():
            return file_path.relative_to(root).as_posix()
        return file_path.name


def iter_target_files(paths: list[Path], cwd: Path) -> list[tuple[Path, str]]:
    results: list[tuple[Path, str]] = []
    seen: set[Path] = set()
    for root in paths:
        if root.is_file():
            resolved = root.resolve()
            if resolved not in seen:
                seen.add(resolved)
                results.append((resolved, display_path(resolved, root.resolve(), cwd)))
            continue
        root_res = root.resolve()
        for entry in sorted(root_res.rglob("*")):
            if not entry.is_file():
                continue
            rel_parts = entry.relative_to(root_res).parts
            if any(part in SKIP_DIRS for part in rel_parts[:-1]):
                continue
            resolved = entry.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            results.append((resolved, display_path(resolved, root_res, cwd)))
    return results


def decode_b64url(segment: str) -> bytes:
    padded = segment.replace("-", "+").replace("_", "/")
    rem = len(padded) % 4
    if rem == 1:
        raise ValueError("invalid base64url segment length")
    if rem:
        padded += "=" * (4 - rem)
    return binascii.a2b_base64(padded.encode("ascii"))


def decode_der_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("unexpected end of DER data")
    tag = data[offset]
    offset += 1
    if (tag & 0x1F) == 0x1F:
        while offset < len(data) and (data[offset] & 0x80):
            offset += 1
        if offset >= len(data):
            raise ValueError("truncated DER multi-byte tag")
        offset += 1
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    elif first_len == 0x80:
        raise ValueError("indefinite DER length not supported")
    else:
        num_octets = first_len & 0x7F
        if num_octets > 4 or offset + num_octets > len(data):
            raise ValueError("invalid DER length octets")
        length = int.from_bytes(data[offset : offset + num_octets], "big")
        offset += num_octets
    end = offset + length
    if end > len(data):
        raise ValueError("DER value exceeds buffer")
    return tag, data[offset:end], end


def parse_asn1_time(tag: int, raw: bytes) -> datetime.date:
    text = raw.decode("ascii")
    if tag == 0x17:  # UTCTime: YYMMDDHHMM[SS](Z|+HHMM|-HHMM)
        m = re.fullmatch(
            r"(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})", text
        )
        if not m:
            raise ValueError(f"invalid UTCTime: {text!r}")
        yy = int(m.group(1))
        year = 1900 + yy if yy >= 50 else 2000 + yy
        month, day = int(m.group(2)), int(m.group(3))
        hour, minute = int(m.group(4)), int(m.group(5))
        second = int(m.group(6) or "0")
        tz_str = m.group(7)
    elif tag == 0x18:  # GeneralizedTime: YYYYMMDDHHMMSS[.frac](Z|+HHMM|-HHMM)
        m = re.fullmatch(
            r"(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?(Z|[+-]\d{4})",
            text,
        )
        if not m:
            raise ValueError(f"invalid GeneralizedTime: {text!r}")
        year = int(m.group(1))
        month, day = int(m.group(2)), int(m.group(3))
        hour, minute, second = int(m.group(4)), int(m.group(5)), int(m.group(6))
        tz_str = m.group(7)
    else:
        raise ValueError(f"unexpected ASN.1 time tag: 0x{tag:02x}")

    if tz_str == "Z":
        tz = datetime.timezone.utc
    else:
        sign = 1 if tz_str[0] == "+" else -1
        tz = datetime.timezone(
            datetime.timedelta(
                hours=sign * int(tz_str[1:3]), minutes=sign * int(tz_str[3:5])
            )
        )
    dt = datetime.datetime(year, month, day, hour, minute, second, tzinfo=tz)
    return dt.astimezone(datetime.timezone.utc).date()


def extract_cert_not_after(der: bytes) -> datetime.date:
    cert_tag, cert_body, _ = decode_der_tlv(der, 0)
    if cert_tag != 0x30:
        raise ValueError("outer X.509 certificate is not a SEQUENCE")
    tbs_tag, tbs_body, _ = decode_der_tlv(cert_body, 0)
    if tbs_tag != 0x30:
        raise ValueError("TBSCertificate is not a SEQUENCE")

    pos = 0
    tag, _, next_pos = decode_der_tlv(tbs_body, pos)
    if tag == 0xA0:  # Optional [0] EXPLICIT Version
        pos = next_pos
        tag, _, next_pos = decode_der_tlv(tbs_body, pos)
    if tag != 0x02:  # serialNumber INTEGER
        raise ValueError("expected serialNumber INTEGER")
    pos = next_pos

    sig_tag, _, pos = decode_der_tlv(tbs_body, pos)
    if sig_tag != 0x30:
        raise ValueError("expected signature AlgorithmIdentifier SEQUENCE")

    issuer_tag, _, pos = decode_der_tlv(tbs_body, pos)
    if issuer_tag != 0x30:
        raise ValueError("expected issuer Name SEQUENCE")

    val_tag, val_body, _ = decode_der_tlv(tbs_body, pos)
    if val_tag != 0x30:
        raise ValueError("expected Validity SEQUENCE")

    nb_tag, nb_val, vpos = decode_der_tlv(val_body, 0)
    parse_asn1_time(nb_tag, nb_val)  # validate notBefore structure too
    na_tag, na_val, _ = decode_der_tlv(val_body, vpos)
    return parse_asn1_time(na_tag, na_val)


def classify_expiry(
    target: datetime.date, today: datetime.date, within: int
) -> tuple[str | None, int]:
    days = (target - today).days
    if days < 0:
        return "EXPIRED", days
    if days <= within:
        return "WARN", days
    return None, days


def scan_cued_dates(
    text: str, rel: str, today: datetime.date, within: int
) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()

    candidates: list[tuple[int, int, datetime.date, str]] = []
    for m in ISO_DATE_RE.finditer(text):
        try:
            d = datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            continue
        candidates.append((m.start(), m.end(), d, m.group(0)))

    for m in DMY_DATE_RE.finditer(text):
        month = MONTH_MAP.get(m.group(2).lower())
        if month is None:
            continue
        try:
            d = datetime.date(int(m.group(3)), month, int(m.group(1)))
        except ValueError:
            continue
        candidates.append((m.start(), m.end(), d, m.group(0)))

    for start, end, d, raw_date in candidates:
        w_start = max(0, start - CUE_WINDOW)
        window = text[w_start : min(len(text), end + CUE_WINDOW)]
        cues = list(EXPIRY_CUE_RE.finditer(window))
        if not cues:
            continue
        cue = min(
            cues,
            key=lambda c: min(
                abs((w_start + c.end()) - start), abs((w_start + c.start()) - end)
            ),
        )
        sev, days = classify_expiry(d, today, within)
        if sev is None:
            continue
        lineno = line_number_at(text, start)
        iso = d.isoformat()
        if (lineno, iso) in seen:
            continue
        seen.add((lineno, iso))
        cue_word = cue.group(0).lower()
        status = f"expired {-days}d ago" if days < 0 else f"expires in {days}d"
        findings.append(
            Finding(
                severity=sev,
                kind="date-cue",
                path=rel,
                line=lineno,
                target_date=iso,
                days_remaining=days,
                detail=f"Date {raw_date} near cue '{cue_word}' ({status})",
            )
        )
    return findings


def scan_jwts(
    text: str, rel: str, today: datetime.date, within: int
) -> list[Finding]:
    findings: list[Finding] = []
    for m in JWT_RE.finditer(text):
        try:
            header = json.loads(decode_b64url(m.group(1)).decode("utf-8"))
            payload = json.loads(decode_b64url(m.group(2)).decode("utf-8"))
        except (ValueError, UnicodeDecodeError, binascii.Error):
            continue
        if not isinstance(header, dict) or not isinstance(payload, dict):
            continue
        lineno = line_number_at(text, m.start())
        alg = str(header.get("alg", "unknown"))

        exp_val = payload.get("exp")
        if isinstance(exp_val, (int, float)) and not isinstance(exp_val, bool):
            try:
                exp_date = datetime.datetime.fromtimestamp(
                    exp_val, tz=datetime.timezone.utc
                ).date()
            except (OverflowError, OSError, ValueError):
                exp_date = None
            if exp_date is not None:
                sev, days = classify_expiry(exp_date, today, within)
                if sev is not None:
                    status = (
                        f"expired {-days}d ago" if days < 0 else f"expires in {days}d"
                    )
                    findings.append(
                        Finding(
                            severity=sev,
                            kind="jwt-exp",
                            path=rel,
                            line=lineno,
                            target_date=exp_date.isoformat(),
                            days_remaining=days,
                            detail=f"JWT (alg={alg}) exp={exp_date.isoformat()} ({status})",
                        )
                    )

        nbf_val = payload.get("nbf")
        if isinstance(nbf_val, (int, float)) and not isinstance(nbf_val, bool):
            try:
                nbf_date = datetime.datetime.fromtimestamp(
                    nbf_val, tz=datetime.timezone.utc
                ).date()
            except (OverflowError, OSError, ValueError):
                nbf_date = None
            if nbf_date is not None:
                days = (nbf_date - today).days
                if days > 0:
                    findings.append(
                        Finding(
                            severity="INFO",
                            kind="jwt-nbf",
                            path=rel,
                            line=lineno,
                            target_date=nbf_date.isoformat(),
                            days_remaining=days,
                            detail=f"JWT (alg={alg}) nbf={nbf_date.isoformat()} not valid for {days}d",
                        )
                    )
    return findings


def scan_pem_certs(
    text: str, rel: str, today: datetime.date, within: int
) -> list[Finding]:
    findings: list[Finding] = []
    for m in PEM_CERT_RE.finditer(text):
        b64_compact = "".join(m.group(1).split())
        try:
            der = binascii.a2b_base64(b64_compact.encode("ascii"))
            not_after = extract_cert_not_after(der)
        except (ValueError, binascii.Error):
            continue
        sev, days = classify_expiry(not_after, today, within)
        if sev is None:
            continue
        lineno = line_number_at(text, m.start())
        status = f"expired {-days}d ago" if days < 0 else f"expires in {days}d"
        findings.append(
            Finding(
                severity=sev,
                kind="x509-cert",
                path=rel,
                line=lineno,
                target_date=not_after.isoformat(),
                days_remaining=days,
                detail=f"X.509 certificate notAfter={not_after.isoformat()} ({status})",
            )
        )
    return findings


def scan_test_dates(
    text: str, rel: str, today: datetime.date
) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()

    def record(pos: int, year: int, month: int, day: int, snippet: str) -> None:
        try:
            d = datetime.date(year, month, day)
        except ValueError:
            return
        lineno = line_number_at(text, pos)
        iso = d.isoformat()
        if (lineno, iso) in seen:
            return
        seen.add((lineno, iso))
        days = (d - today).days
        rel_str = f"{-days}d in the past" if days < 0 else f"{days}d from today"
        findings.append(
            Finding(
                severity="INFO",
                kind="test-hardcoded-date",
                path=rel,
                line=lineno,
                target_date=iso,
                days_remaining=days,
                detail=f"Hardcoded 202x test date '{snippet}' ({rel_str})",
            )
        )

    for m in TEST_DATE_ISO_RE.finditer(text):
        record(m.start(), int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(0))
    for m in TEST_DATE_PY_RE.finditer(text):
        record(m.start(), int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(0))
    for m in TEST_DATE_JS_NUM_RE.finditer(text):
        # JavaScript Date(year, monthIndex, day) uses 0-based months.
        record(
            m.start(),
            int(m.group(1)),
            int(m.group(2)) + 1,
            int(m.group(3)),
            m.group(0),
        )
    for m in TEST_DATE_OTHER_RE.finditer(text):
        record(m.start(), int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(0))
    return findings


def strip_yaml_comment(raw: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(raw):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or raw[idx - 1].isspace():
                return raw[:idx].strip()
    return raw.strip()


def extract_yaml_scalars(raw_val: str) -> list[str]:
    cleaned = strip_yaml_comment(raw_val)
    if not cleaned:
        return []
    if cleaned.startswith("[") and cleaned.endswith("]"):
        items = [part.strip().strip("'\"") for part in cleaned[1:-1].split(",")]
        return [item for item in items if item]
    return [cleaned.strip("'\"")]


def lookup_eol(key: str, raw_val: str) -> tuple[str, str, str] | None:
    val = raw_val.strip().lower()
    if not val or "${{" in val:
        return None
    if key == "runs-on":
        eol = EOL_RUNNERS.get(val)
        return ("eol-runner", f"GitHub Actions runner '{val}'", eol) if eol else None
    if key == "node-version":
        m = re.match(r"^v?(\d+)(?:\.[\dx*]+)*$", val)
        if not m:
            return None
        major = m.group(1)
        eol = EOL_NODE.get(major)
        return ("eol-runtime", f"Node.js {val} (line {major}.x)", eol) if eol else None
    if key == "python-version":
        m = re.match(r"^(\d+\.\d+)(?:\.[\dx*]+|-dev)?$", val)
        if not m:
            return None
        branch = m.group(1)
        eol = EOL_PYTHON.get(branch)
        return ("eol-runtime", f"Python {val} (branch {branch})", eol) if eol else None
    return None


def scan_workflow_eol(
    text: str, rel: str, today: datetime.date, within: int
) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[int, str, str]] = set()
    active_key: str | None = None
    active_indent: int = -1

    def check_values(lineno: int, key: str, values: list[str]) -> None:
        for val in values:
            hit = lookup_eol(key, val)
            if hit is None:
                continue
            kind, label, eol_str = hit
            eol_date = datetime.date.fromisoformat(eol_str)
            sev, days = classify_expiry(eol_date, today, within)
            if sev is None:
                continue
            dedup = (lineno, kind, val.lower())
            if dedup in seen:
                continue
            seen.add(dedup)
            status = f"EOL {-days}d ago" if days < 0 else f"EOL in {days}d"
            findings.append(
                Finding(
                    severity=sev,
                    kind=kind,
                    path=rel,
                    line=lineno,
                    target_date=eol_str,
                    days_remaining=days,
                    detail=f"{label} EOL={eol_str} ({status})",
                )
            )

    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m_key = YAML_KEY_RE.match(line)
        if m_key:
            indent = len(m_key.group(1))
            key = m_key.group(2)
            rhs = strip_yaml_comment(m_key.group(3))
            if rhs:
                check_values(lineno, key, extract_yaml_scalars(rhs))
                active_key = None
                active_indent = -1
            else:
                active_key = key
                active_indent = indent
            continue

        if active_key is not None:
            m_item = YAML_LIST_ITEM_RE.match(line)
            if m_item and len(m_item.group(1)) >= active_indent:
                check_values(lineno, active_key, extract_yaml_scalars(m_item.group(2)))
                continue
            cur_indent = len(line) - len(line.lstrip(" "))
            if cur_indent <= active_indent:
                active_key = None
                active_indent = -1

    return findings


def run_scan(
    paths: list[Path],
    today: datetime.date,
    within: int,
    ext_check: bool,
    cwd: Path,
) -> tuple[list[Finding], bool]:
    findings: list[Finding] = []
    table_date = datetime.date.fromisoformat(TABLE_AS_OF)
    table_age = (today - table_date).days
    table_stale = table_age > STALE_AFTER_DAYS

    if ext_check and table_stale:
        findings.append(
            Finding(
                severity="WARN",
                kind="eol-table-stale",
                path="<embedded-eol-table>",
                line=0,
                target_date=TABLE_AS_OF,
                days_remaining=None,
                detail=(
                    f"Embedded EOL table (as of {TABLE_AS_OF}) is {table_age}d old "
                    f"(>{STALE_AFTER_DAYS}d); verify upstream schedules"
                ),
            )
        )

    for file_path, rel in iter_target_files(paths, cwd):
        try:
            if file_path.stat().st_size > MAX_FILE_BYTES:
                continue
            raw = file_path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw:
            continue
        text = raw.decode("utf-8", errors="replace")

        findings.extend(scan_cued_dates(text, rel, today, within))
        findings.extend(scan_jwts(text, rel, today, within))
        if "-----BEGIN CERTIFICATE-----" in text:
            findings.extend(scan_pem_certs(text, rel, today, within))
        if is_test_file(file_path):
            findings.extend(scan_test_dates(text, rel, today))
        if ext_check and file_path.suffix.lower() in {".yml", ".yaml"}:
            findings.extend(scan_workflow_eol(text, rel, today, within))

    findings.sort(
        key=lambda f: (
            f.days_remaining is None,
            f.days_remaining if f.days_remaining is not None else 0,
            f.path,
            f.line,
            f.kind,
        )
    )
    return findings, table_stale


def format_text(
    clock_line: str, findings: list[Finding], within: int, ext_check: bool
) -> str:
    lines = [clock_line]
    if not findings:
        mode = "with --ext-check" if ext_check else "standard scan"
        lines.append(f"OK: no findings within {within} days ({mode}).")
        return "\n".join(lines)

    for f in findings:
        loc = f"{f.path}:{f.line}" if f.line > 0 else f.path
        days_tag = (
            f"{f.days_remaining:+d}d" if f.days_remaining is not None else "n/a"
        )
        lines.append(
            f"[{f.severity:<7}] {days_tag:>7}  {f.kind:<19}  {loc}  {f.detail}"
        )

    expired = sum(1 for f in findings if f.severity == "EXPIRED")
    warn = sum(1 for f in findings if f.severity == "WARN")
    info = sum(1 for f in findings if f.severity == "INFO")
    lines.append(
        f"SUMMARY: {expired} expired, {warn} warning(s), {info} info ({len(findings)} total)"
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="timebomb.py",
        description="Scan files for expired or expiring dates, JWTs, X.509 certs, test dates, and EOL CI runners.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="File(s) or directory(ies) to scan (default: current directory)",
    )
    parser.add_argument(
        "--today",
        metavar="YYYY-MM-DD",
        help="Override UTC today date for deterministic runs",
    )
    parser.add_argument(
        "--within",
        type=int,
        default=90,
        metavar="DAYS",
        help="Warn on items expiring within DAYS (default: 90)",
    )
    parser.add_argument(
        "--ext-check",
        action="store_true",
        help="Check GitHub Actions runs-on / node-version / python-version against embedded EOL table",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format: text (default) or json",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Shorthand for --format json",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.within < 0:
        print("error: --within must be >= 0", file=sys.stderr)
        return 2

    if args.today is not None:
        try:
            today = parse_iso_strict(args.today)
        except ValueError as exc:
            print(f"error: invalid --today value: {exc}", file=sys.stderr)
            return 2
    else:
        today = datetime.datetime.now(datetime.timezone.utc).date()

    target_paths: list[Path] = []
    for raw_path in args.paths:
        p = Path(raw_path)
        if not p.exists():
            print(f"error: path does not exist: {raw_path}", file=sys.stderr)
            return 2
        target_paths.append(p)

    clock_line = f"CLOCK: today is {today.isoformat()} (UTC)"
    findings, table_stale = run_scan(
        target_paths, today, args.within, args.ext_check, Path.cwd().resolve()
    )

    out_format = "json" if args.as_json else args.format
    expired_count = sum(1 for f in findings if f.severity == "EXPIRED")
    warn_count = sum(1 for f in findings if f.severity == "WARN")
    info_count = sum(1 for f in findings if f.severity == "INFO")

    if out_format == "json":
        payload = {
            "clock": clock_line,
            "today": today.isoformat(),
            "within_days": args.within,
            "ext_check": args.ext_check,
            "table_as_of": TABLE_AS_OF,
            "table_stale": table_stale,
            "summary": {
                "expired": expired_count,
                "warnings": warn_count,
                "info": info_count,
                "total": len(findings),
            },
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=True))
    else:
        print(format_text(clock_line, findings, args.within, args.ext_check))

    return 1 if expired_count > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
