"""Deterministic unit and CLI tests for skills/timebomb/scripts/timebomb.py."""
from __future__ import annotations

import base64
import datetime
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "skills" / "timebomb" / "scripts" / "timebomb.py"
EXAMPLES_DIR = REPO_ROOT / "examples"
FIXED_TODAY = "2026-12-15"

sys.path.insert(0, str(SCRIPT_PATH.parent))
import timebomb  # noqa: E402


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def build_synthetic_cert_pem(
    not_before: tuple[int, str],
    not_after: tuple[int, str],
    include_version: bool = True,
) -> str:
    """Build a minimal synthetic X.509 PEM certificate (no private key)."""
    nb_tag, nb_str = not_before
    na_tag, na_str = not_after

    version = _der_tlv(0xA0, _der_tlv(0x02, b"\x02")) if include_version else b""
    serial = _der_tlv(0x02, b"\x01")
    sig_alg = _der_tlv(0x30, _der_tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"))
    issuer = _der_tlv(0x30, b"")
    validity = _der_tlv(
        0x30,
        _der_tlv(nb_tag, nb_str.encode("ascii"))
        + _der_tlv(na_tag, na_str.encode("ascii")),
    )
    subject = _der_tlv(0x30, b"")
    spki = _der_tlv(0x30, b"")

    tbs = _der_tlv(0x30, version + serial + sig_alg + issuer + validity + subject + spki)
    sig_val = _der_tlv(0x03, b"\x00\x01\x02")
    cert_der = _der_tlv(0x30, tbs + sig_alg + sig_val)

    b64 = base64.b64encode(cert_der).decode("ascii")
    wrapped = "\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN CERTIFICATE-----\n{wrapped}\n-----END CERTIFICATE-----\n"


def build_synthetic_jwt(header: dict, payload: dict, sig: str = "") -> str:
    def _enc(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_enc(header)}.{_enc(payload)}.{sig}"


def run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


class TestTimebombDetectors(unittest.TestCase):
    def test_comment_dates_iso_and_dmy_and_distance(self) -> None:
        marker_t = "TO" + "DO"
        marker_f = "FIX" + "ME"
        filler = "x" * 160
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "flags.py"
            p.write_text(
                "\n".join(
                    [
                        "# deprecated: remove after 2026-12-01",
                        "# License valid through 25 Dec 2026",
                        f"# {marker_t} sunset old api by 2027-01-10",
                        f"# {marker_f} deadline 2027-06-01",  # outside default 90d window
                        f"# expires soon {filler} 2026-11-01",  # >120 chars away
                        "# plain historical release date 2026-01-01",  # no expiry cue
                    ]
                ),
                encoding="utf-8",
            )
            proc = run_cli("--today", FIXED_TODAY, "--json", str(tmp))
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertEqual(data["clock"], f"CLOCK: today is {FIXED_TODAY} (UTC)")
            dates = [(f["target_date"], f["severity"], f["days_remaining"]) for f in data["findings"]]
            self.assertEqual(
                dates,
                [
                    ("2026-12-01", "EXPIRED", -14),
                    ("2026-12-25", "WARN", 10),
                    ("2027-01-10", "WARN", 26),
                ],
            )

    def test_leap_day_and_invalid_calendar_dates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "leap.txt"
            p.write_text(
                "\n".join(
                    [
                        "expires 2024-02-29",  # valid leap day (expired)
                        "expires 2025-02-29",  # invalid non-leap day -> ignored
                        "deadline 29 Feb 2028",  # valid future leap day
                    ]
                ),
                encoding="utf-8",
            )
            proc = run_cli("--today", FIXED_TODAY, "--within", "500", "--json", str(tmp))
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            found = [(f["target_date"], f["severity"]) for f in data["findings"]]
            self.assertEqual(found, [("2024-02-29", "EXPIRED"), ("2028-02-29", "WARN")])

    def test_jwt_exp_nbf_and_utc_midnight_boundary(self) -> None:
        # 2026-12-14T23:59:59Z -> expired (-1d relative to 2026-12-15 UTC)
        ts_just_expired = int(
            datetime.datetime(2026, 12, 14, 23, 59, 59, tzinfo=datetime.timezone.utc).timestamp()
        )
        # 2026-12-15T00:00:00Z -> expires today (0d, WARN, not EXPIRED)
        ts_today = int(
            datetime.datetime(2026, 12, 15, 0, 0, 0, tzinfo=datetime.timezone.utc).timestamp()
        )
        # 2027-02-01T00:00:00Z -> nbf in the future (+48d, INFO)
        ts_future_nbf = int(
            datetime.datetime(2027, 2, 1, 0, 0, 0, tzinfo=datetime.timezone.utc).timestamp()
        )
        # 2029-01-01 -> far future exp (outside 90d window)
        ts_far = int(
            datetime.datetime(2029, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc).timestamp()
        )

        jwt_expired = build_synthetic_jwt({"alg": "none"}, {"sub": "a", "exp": ts_just_expired})
        jwt_today = build_synthetic_jwt(
            {"alg": "HS256"}, {"sub": "b", "exp": ts_today, "nbf": ts_future_nbf}, sig="fakesig"
        )
        jwt_far = build_synthetic_jwt({"alg": "none"}, {"sub": "c", "exp": ts_far})

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "jwts.txt"
            p.write_text(f"{jwt_expired}\n{jwt_today}\n{jwt_far}\n", encoding="utf-8")
            proc = run_cli("--today", FIXED_TODAY, "--json", str(tmp))
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            rows = [(f["kind"], f["severity"], f["target_date"], f["days_remaining"]) for f in data["findings"]]
            self.assertEqual(
                rows,
                [
                    ("jwt-exp", "EXPIRED", "2026-12-14", -1),
                    ("jwt-exp", "WARN", "2026-12-15", 0),
                    ("jwt-nbf", "INFO", "2027-02-01", 48),
                ],
            )

        # Verify zero-day WARN + INFO alone exits 0 (not 1).
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "warn_only.txt"
            p.write_text(f"{jwt_today}\n", encoding="utf-8")
            proc = run_cli("--today", FIXED_TODAY, "--json", str(tmp))
            self.assertEqual(proc.returncode, 0)

    def test_synthetic_x509_pem_utctime_and_generalized_time(self) -> None:
        # UTCTime expired: 261201000000Z (2026-12-01)
        cert_utc_expired = build_synthetic_cert_pem(
            (0x17, "250101000000Z"), (0x17, "261201000000Z"), include_version=True
        )
        # UTCTime v1 (no optional version field) expiring in 30d: 270114000000Z (2027-01-14)
        cert_v1_warn = build_synthetic_cert_pem(
            (0x17, "250101000000Z"), (0x17, "270114000000Z"), include_version=False
        )
        # GeneralizedTime with timezone offset crossing UTC midnight:
        # 2026-12-15 01:00:00 +0500 == 2026-12-14 20:00:00 UTC -> expired (-1d)!
        cert_gen_tz = build_synthetic_cert_pem(
            (0x18, "20250101000000Z"), (0x18, "20261215010000+0500"), include_version=True
        )
        # GeneralizedTime far future (2051) -> outside 90d window, not reported
        cert_gen_far = build_synthetic_cert_pem(
            (0x18, "20250101000000Z"), (0x18, "20510101000000Z"), include_version=True
        )

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bundle.pem"
            p.write_text(
                cert_utc_expired + cert_v1_warn + cert_gen_tz + cert_gen_far,
                encoding="utf-8",
            )
            proc = run_cli("--today", FIXED_TODAY, "--json", str(tmp))
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            rows = [(f["kind"], f["severity"], f["target_date"], f["days_remaining"]) for f in data["findings"]]
            self.assertEqual(
                rows,
                [
                    ("x509-cert", "EXPIRED", "2026-12-01", -14),
                    ("x509-cert", "EXPIRED", "2026-12-14", -1),
                    ("x509-cert", "WARN", "2027-01-14", 30),
                ],
            )

    def test_hardcoded_test_dates_info_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "tests"
            tdir.mkdir()
            (tdir / "sample.test.js").write_text(
                "const a = new Date('2026-06-01');\nconst b = new Date(2026, 4, 15);\n",
                encoding="utf-8",
            )
            (tdir / "test_dates.py").write_text(
                "import datetime\nD = datetime.datetime(2026, 1, 10)\n",
                encoding="utf-8",
            )
            # Non-test file should NOT trigger detector 4.
            (Path(tmp) / "app.py").write_text(
                "import datetime\nD = datetime.datetime(2026, 1, 10)\n",
                encoding="utf-8",
            )
            proc = run_cli("--today", FIXED_TODAY, "--json", str(tmp))
            # INFO findings never trigger exit code 1.
            self.assertEqual(proc.returncode, 0)
            data = json.loads(proc.stdout)
            self.assertEqual(data["summary"]["expired"], 0)
            self.assertEqual(data["summary"]["info"], 3)
            dates = sorted(f["target_date"] for f in data["findings"])
            self.assertEqual(dates, ["2026-01-10", "2026-05-15", "2026-06-01"])
            self.assertTrue(all(f["severity"] == "INFO" for f in data["findings"]))
            self.assertTrue(all("app.py" not in f["path"] for f in data["findings"]))

    def test_ext_check_eol_and_table_staleness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "ci.yml"
            wf.write_text(
                "\n".join(
                    [
                        "jobs:",
                        "  build:",
                        "    runs-on: ubuntu-20.04",
                        "    steps:",
                        "      - uses: actions/setup-node@v4",
                        "        with:",
                        '          node-version: "20"',
                        "      - uses: actions/setup-python@v5",
                        "        with:",
                        "          python-version:",
                        '            - "3.10"',
                        '            - "3.12"',
                    ]
                ),
                encoding="utf-8",
            )
            # Without --ext-check, workflow EOL items are not scanned.
            proc_off = run_cli("--today", FIXED_TODAY, "--json", str(tmp))
            self.assertEqual(proc_off.returncode, 0)
            self.assertEqual(json.loads(proc_off.stdout)["findings"], [])

            # With --ext-check on 2026-12-15: ubuntu-20.04, node 20, python 3.10 expired; table fresh.
            proc_on = run_cli("--today", FIXED_TODAY, "--ext-check", "--json", str(tmp))
            self.assertEqual(proc_on.returncode, 1)
            data = json.loads(proc_on.stdout)
            self.assertFalse(data["table_stale"])
            kinds = [(f["kind"], f["severity"], f["target_date"]) for f in data["findings"]]
            self.assertEqual(
                kinds,
                [
                    ("eol-runner", "EXPIRED", "2025-04-15"),
                    ("eol-runtime", "EXPIRED", "2026-04-30"),
                    ("eol-runtime", "EXPIRED", "2026-10-31"),
                ],
            )

        # Table staleness test with --today 2028-06-01 (>400 days past 2026-12-15).
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "clean.txt").write_text("hello world\n", encoding="utf-8")
            proc_stale = run_cli("--today", "2028-06-01", "--ext-check", "--json", str(tmp))
            # Stale table is WARN only, so exit code remains 0.
            self.assertEqual(proc_stale.returncode, 0)
            data = json.loads(proc_stale.stdout)
            self.assertTrue(data["table_stale"])
            self.assertEqual(len(data["findings"]), 1)
            self.assertEqual(data["findings"][0]["kind"], "eol-table-stale")
            self.assertEqual(data["findings"][0]["severity"], "WARN")

    def test_within_window_and_exit_codes_and_ascii_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "soon.txt"
            p.write_text("# sunset 2027-01-14\n", encoding="utf-8")  # +30d from 2026-12-15

            narrow = run_cli("--today", FIXED_TODAY, "--within", "10", "--format", "text", str(tmp))
            self.assertEqual(narrow.returncode, 0)
            self.assertTrue(narrow.stdout.startswith(f"CLOCK: today is {FIXED_TODAY} (UTC)\n"))
            self.assertIn("OK: no findings within 10 days", narrow.stdout)

            wide = run_cli("--today", FIXED_TODAY, "--within", "45", "--format", "text", str(tmp))
            self.assertEqual(wide.returncode, 0)
            self.assertIn("[WARN   ]", wide.stdout)
            self.assertIn("+30d", wide.stdout)
            # Verify pure ASCII output.
            self.assertTrue(wide.stdout.isascii())

        # Invalid CLI usage -> exit code 2.
        self.assertEqual(run_cli("--today", "not-a-date", str(EXAMPLES_DIR)).returncode, 2)
        self.assertEqual(run_cli("--within", "-5", str(EXAMPLES_DIR)).returncode, 2)
        self.assertEqual(run_cli("does-not-exist-path-xyz").returncode, 2)

    def test_examples_directory_end_to_end(self) -> None:
        proc = run_cli("--today", FIXED_TODAY, "--ext-check", "--json", str(EXAMPLES_DIR))
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        kinds = {f["kind"] for f in data["findings"]}
        self.assertTrue({"date-cue", "jwt-exp", "eol-runner", "eol-runtime"}.issubset(kinds))
        # Ensure findings are sorted by days_remaining ascending.
        days_list = [f["days_remaining"] for f in data["findings"] if f["days_remaining"] is not None]
        self.assertEqual(days_list, sorted(days_list))

    def test_malformed_der_and_jwt_do_not_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.txt"
            p.write_text(
                "eyJub3Rqc29u.eyJub3Rqc29u.sig\n"
                "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                encoding="utf-8",
            )
            proc = run_cli("--today", FIXED_TODAY, "--json", str(tmp))
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(json.loads(proc.stdout)["findings"], [])


if __name__ == "__main__":
    unittest.main()
