"""tests/test_codehealth.py -- Utilities tab code-health scanners (backlog #51).

Coverage:
  - Each of the four scanners (coverage / ruff / secrets / tech_debt)
    with happy + failure paths
  - _worst_level rollup
  - State persistence (load/save/is_stale)
  - run_in_background guard (no double-runs)
  - Routes /api/codehealth/status + /api/codehealth/run + 409 conflict

All subprocess calls are mocked so the suite stays fast (~100ms) and
deterministic regardless of what's on disk. The two routes are tested
with the Flask client. tmp_path redirects STATE_FILE per-test so the
on-disk state file is never touched.
"""

from __future__ import annotations

import json
import subprocess

import pytest

import codehealth


@pytest.fixture
def ch_tmp(tmp_path, monkeypatch):
    """Redirect STATE_FILE + EMITTED_FILE + BACKLOG_PATH + BACKLOG_INBOX_PATH
    to tmp_path so tests don't touch the real codehealth_state.json /
    emitted.json / BACKLOG.md / backlog_inbox.md next to the running tray."""
    state_path = tmp_path / "codehealth_state.json"
    emitted_path = tmp_path / "codehealth_emitted.json"
    backlog_path = tmp_path / "BACKLOG.md"
    inbox_path = tmp_path / "backlog_inbox.md"
    monkeypatch.setattr(codehealth, "STATE_FILE", str(state_path))
    monkeypatch.setattr(codehealth, "EMITTED_FILE", str(emitted_path))
    monkeypatch.setattr(codehealth, "BACKLOG_PATH", str(backlog_path))
    monkeypatch.setattr(codehealth, "BACKLOG_INBOX_PATH", str(inbox_path))
    monkeypatch.setattr(codehealth, "HISTORY_FILE", str(tmp_path / "codehealth_history.json"))
    monkeypatch.setattr(codehealth, "SCHEDULE_FILE", str(tmp_path / "codehealth_schedule.json"))
    yield {
        "state": state_path,
        "emitted": emitted_path,
        "backlog": backlog_path,
        "inbox": inbox_path,
        "history": tmp_path / "codehealth_history.json",
        "schedule": tmp_path / "codehealth_schedule.json",
        "tmp": tmp_path,
    }


# ─── load_state / save_state / is_stale ─────────────────────────────


class TestStatePersistence:
    def test_load_missing_returns_empty_dict(self, ch_tmp):
        assert codehealth.load_state() == {}

    def test_save_and_load_round_trip(self, ch_tmp):
        payload = {"finished_at": "2026-05-26T10:00:00", "scanners": {}}
        assert codehealth.save_state(payload)
        assert codehealth.load_state() == payload

    def test_load_malformed_json_returns_empty(self, ch_tmp):
        ch_tmp["state"].write_text("{ not json")
        assert codehealth.load_state() == {}

    def test_is_stale_no_timestamp(self, ch_tmp):
        assert codehealth.is_stale({}) is True

    def test_is_stale_fresh_returns_false(self, ch_tmp):
        from datetime import datetime

        now = datetime.now().isoformat(timespec="seconds")
        assert codehealth.is_stale({"finished_at": now}) is False

    def test_is_stale_old_returns_true(self, ch_tmp):
        # 30 days ago -- well past the 7-day threshold.
        assert codehealth.is_stale({"finished_at": "2026-04-01T00:00:00"}) is True

    def test_is_stale_unparseable_timestamp_returns_true(self, ch_tmp):
        assert codehealth.is_stale({"finished_at": "not-a-date"}) is True


# ─── scan_coverage ──────────────────────────────────────────────────


class TestScanCoverage:
    def test_missing_coverage_file(self, ch_tmp, monkeypatch):
        # Point _REPO_ROOT at an empty tmp dir so there is no .coverage file.
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        result = codehealth.scan_coverage()
        assert result["ok"] is False
        assert ".coverage file not found" in result["error"]

    def test_happy_path_parses_total(self, ch_tmp, mocker, monkeypatch):
        # Pretend .coverage exists so we hit the subprocess path.
        cov_path = ch_tmp["tmp"] / ".coverage"
        cov_path.write_bytes(b"")
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps(
            {
                "totals": {"percent_covered": 87.2},
                "files": {
                    "a.py": {"summary": {"percent_covered": 50}},
                    "b.py": {"summary": {"percent_covered": 95}},
                },
            }
        )
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        result = codehealth.scan_coverage()
        assert result["ok"] is True
        assert result["level"] == "ok"
        assert "87.2%" in result["summary"]
        assert result["details"][0]["file"] == "a.py"  # worst file first

    def test_far_below_gate_is_a_partial_run_not_critical(self, ch_tmp, mocker, monkeypatch):
        """2026-10-25: a one-file test run left a 12.6% .coverage; the scan
        called it critical, raised a Dashboard concern and filed a P0 row.
        The gate blocks any commit below 80%, so this is a partial run."""
        cov_path = ch_tmp["tmp"] / ".coverage"
        cov_path.write_bytes(b"")
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps({"totals": {"percent_covered": 12.6}, "files": {}})
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        result = codehealth.scan_coverage()
        assert result["level"] == "warning"
        assert result["likely_partial"] is True
        assert "partial" in result["summary"]
        assert "12.6%" in result["summary"]

    def test_between_50_and_80_is_warning(self, ch_tmp, mocker, monkeypatch):
        cov_path = ch_tmp["tmp"] / ".coverage"
        cov_path.write_bytes(b"")
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps({"totals": {"percent_covered": 70.0}, "files": {}})
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        result = codehealth.scan_coverage()
        assert result["level"] == "warning"
        assert result["likely_partial"] is True

    def test_at_or_above_gate_is_ok(self, ch_tmp, mocker, monkeypatch):
        cov_path = ch_tmp["tmp"] / ".coverage"
        cov_path.write_bytes(b"")
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        mocker.patch("codehealth.coverage_gate", return_value=80)
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps({"totals": {"percent_covered": 80.0}, "files": {}})
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        result = codehealth.scan_coverage()
        assert result["level"] == "ok"
        assert result["likely_partial"] is False

    def test_timeout_returns_error_dict(self, ch_tmp, mocker, monkeypatch):
        cov_path = ch_tmp["tmp"] / ".coverage"
        cov_path.write_bytes(b"")
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        mocker.patch(
            "codehealth.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="x", timeout=60),
        )
        result = codehealth.scan_coverage()
        assert result["ok"] is False

    def test_stale_coverage_demotes_severity_and_tags_summary(self, ch_tmp, mocker, monkeypatch):
        """User report 2026-05-27: card showed '57.1% (warning)' against a
        16-day-old .coverage file. Stale data must not drive severity --
        downgrade to info and tag the summary as stale so the user knows
        not to trust the number."""
        import os
        import time

        cov_path = ch_tmp["tmp"] / ".coverage"
        cov_path.write_bytes(b"")
        # Set the file's mtime to 10 days ago.
        ten_days_ago = time.time() - (10 * 86400)
        os.utime(cov_path, (ten_days_ago, ten_days_ago))
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 0
        # Would normally be 'warning' at 57.1% -- but staleness demotes to info.
        mock_proc.stdout = json.dumps({"totals": {"percent_covered": 57.1}, "files": {}})
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        result = codehealth.scan_coverage()
        assert result["is_stale"] is True
        assert result["level"] == "info", f"stale .coverage must NOT drive warning/critical; got {result['level']}"
        assert "stale" in result["summary"].lower()
        assert "57.1%" in result["summary"]  # number still shown
        assert result["coverage_age_days"] is not None and result["coverage_age_days"] >= 9.5

    def test_fresh_coverage_uses_real_severity(self, ch_tmp, mocker, monkeypatch):
        """The inverse: a fresh .coverage file with the same 57.1% MUST
        fire warning. Staleness is the override -- when data is fresh,
        the threshold ladder applies normally."""
        cov_path = ch_tmp["tmp"] / ".coverage"
        cov_path.write_bytes(b"")  # mtime = now -> NOT stale
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = json.dumps({"totals": {"percent_covered": 57.1}, "files": {}})
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        result = codehealth.scan_coverage()
        assert result["is_stale"] is False
        assert result["level"] == "warning"
        assert "stale" not in result["summary"].lower()


# ─── scan_ruff ──────────────────────────────────────────────────────


class TestScanRuff:
    def test_clean_returns_ok(self, mocker):
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = "[]"
        mock_proc.stderr = ""
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        result = codehealth.scan_ruff()
        assert result["ok"] is True
        assert result["level"] == "ok"
        assert result["count"] == 0

    def test_security_finding_promotes_to_critical(self, mocker):
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 1
        mock_proc.stdout = json.dumps(
            [
                {
                    "code": "S105",
                    "message": "hardcoded password",
                    "filename": "x.py",
                    "location": {"row": 10},
                }
            ]
        )
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        result = codehealth.scan_ruff()
        assert result["level"] == "critical"
        assert result["count"] == 1

    def test_correctness_finding_is_warning(self, mocker):
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 1
        mock_proc.stdout = json.dumps(
            [
                {
                    "code": "F401",
                    "message": "unused import",
                    "filename": "x.py",
                    "location": {"row": 1},
                }
            ]
        )
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        assert codehealth.scan_ruff()["level"] == "warning"

    def test_modernisation_only_is_info(self, mocker):
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 1
        mock_proc.stdout = json.dumps(
            [
                {"code": "UP038", "message": "x", "filename": "x.py", "location": {"row": 1}},
                {"code": "UP038", "message": "y", "filename": "y.py", "location": {"row": 2}},
            ]
        )
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        result = codehealth.scan_ruff()
        assert result["level"] == "info"
        assert result["count"] == 2

    def test_unexpected_returncode_returns_error_dict(self, mocker):
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 2
        mock_proc.stdout = ""
        mock_proc.stderr = "ruff blew up"
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        assert codehealth.scan_ruff()["ok"] is False

    def test_malformed_json_returns_error_dict(self, mocker):
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = "not json"
        mock_proc.stderr = ""
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        assert codehealth.scan_ruff()["ok"] is False


# ─── scan_secrets ───────────────────────────────────────────────────


class TestScanSecrets:
    def test_clean_returns_ok(self, mocker):
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = ""
        mock_proc.stderr = ""
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        result = codehealth.scan_secrets()
        assert result["ok"] is True
        assert result["level"] == "ok"
        assert result["count"] == 0

    def test_leak_promotes_to_critical(self, mocker):
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 1
        mock_proc.stdout = "Finding: <REDACTED>\nFinding: <REDACTED>\n"
        mock_proc.stderr = ""
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        result = codehealth.scan_secrets()
        assert result["level"] == "critical"
        assert result["count"] == 2
        # Detail bodies redacted -- we must never echo the actual secret.
        assert result["details"] == []

    def test_secrets_finding_count_falls_back_to_one_when_unparseable(self, mocker):
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 1
        mock_proc.stdout = "leaks found but no 'Finding:' marker"
        mock_proc.stderr = ""
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        result = codehealth.scan_secrets()
        assert result["level"] == "critical"
        assert result["count"] == 1


# ─── scan_tech_debt ─────────────────────────────────────────────────


class TestScanTechDebt:
    def test_empty_repo_is_ok(self, ch_tmp, monkeypatch):
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        result = codehealth.scan_tech_debt()
        assert result["ok"] is True
        assert result["level"] == "ok"
        assert result["count"] == 0

    def test_counts_todo_markers(self, ch_tmp, monkeypatch):
        (ch_tmp["tmp"] / "a.py").write_text("# TODO: fix this\nx = 1\n# FIXME later\n")
        (ch_tmp["tmp"] / "b.py").write_text("# XXX hack\n# HACK\n")
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        result = codehealth.scan_tech_debt()
        # 2 in a.py + 2 in b.py = 4 markers
        assert result["details"]["todos"]  # samples populated
        # count = markers + large_files; no large files here.
        assert result["count"] == 4

    def test_flags_large_files(self, ch_tmp, monkeypatch):
        big = "\n".join("x = 1" for _ in range(5500))
        (ch_tmp["tmp"] / "huge.py").write_text(big)
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        result = codehealth.scan_tech_debt()
        large = result["details"]["large_files"]
        assert len(large) == 1
        assert large[0]["file"] == "huge.py"
        assert large[0]["lines"] >= 5500

    def test_skips_generated_dirs(self, ch_tmp, monkeypatch):
        (ch_tmp["tmp"] / "__pycache__").mkdir()
        (ch_tmp["tmp"] / "__pycache__" / "junk.py").write_text("# TODO ignore me")
        (ch_tmp["tmp"] / ".git").mkdir()
        (ch_tmp["tmp"] / ".git" / "config").write_text("# TODO never")
        (ch_tmp["tmp"] / "real.py").write_text("# TODO real\n")
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        result = codehealth.scan_tech_debt()
        # Only the real.py TODO should count.
        assert result["count"] == 1

    def test_html_files_scanned(self, ch_tmp, monkeypatch):
        (ch_tmp["tmp"] / "templates").mkdir()
        (ch_tmp["tmp"] / "templates" / "x.html").write_text("<!-- FIXME ui -->\n")
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        result = codehealth.scan_tech_debt()
        assert result["count"] == 1


class TestTechDebtMatchesWeeklyAudit:
    """2026-11-28: the card counted 58 markers while the weekly audit found 0
    -- it matched the bare word anywhere, walked tests/, and read the
    scanners' own docs and the generated backlog.html."""

    def _scan(self, ch_tmp, monkeypatch):
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        return codehealth.scan_tech_debt()

    def test_marker_outside_a_comment_is_not_counted(self, ch_tmp, monkeypatch):
        (ch_tmp["tmp"] / "sop.py").write_text('DONE, TODO = "ok", "[ ]"\nprint(TODO)\n')
        (ch_tmp["tmp"] / "ui.js").write_text("rows.push(`<div>TODO / FIXME markers</div>`);\n")
        assert self._scan(ch_tmp, monkeypatch)["count"] == 0

    def test_block_comment_line_is_counted(self, ch_tmp, monkeypatch):
        (ch_tmp["tmp"] / "a.js").write_text("/**\n * TODO: split this\n */\n")
        assert self._scan(ch_tmp, monkeypatch)["count"] == 1

    def test_top_level_tests_dir_is_skipped(self, ch_tmp, monkeypatch):
        tests_dir = ch_tmp["tmp"] / "tests"
        tests_dir.mkdir()
        (tests_dir / "test_x.py").write_text("# TODO fixture\n" + "x = 1\n" * 5200)
        result = self._scan(ch_tmp, monkeypatch)
        assert result["count"] == 0
        assert result["details"]["large_files"] == []

    def test_nested_tests_dir_is_still_scanned(self, ch_tmp, monkeypatch):
        nested = ch_tmp["tmp"] / "pkg" / "tests"
        nested.mkdir(parents=True)
        (nested / "helper.py").write_text("# TODO real\n")
        assert self._scan(ch_tmp, monkeypatch)["count"] == 1

    def test_files_about_the_markers_are_skipped(self, ch_tmp, monkeypatch):
        (ch_tmp["tmp"] / "scripts").mkdir()
        for rel in ("codehealth.py", "scripts/check_tech_debt.py", "architecture.html", "backlog.html"):
            (ch_tmp["tmp"] / rel).write_text("# TODO about markers\n<!-- TODO -->\n")
        (ch_tmp["tmp"] / "scripts" / "other.py").write_text("# TODO real\n")
        result = self._scan(ch_tmp, monkeypatch)
        assert result["count"] == 1
        assert result["details"]["todos"][0]["file"].replace("\\", "/") == "scripts/other.py"

    def test_skipped_file_still_gets_a_large_file_finding(self, ch_tmp, monkeypatch):
        (ch_tmp["tmp"] / "architecture.html").write_text("<p>x</p>\n" * 5100)
        large = self._scan(ch_tmp, monkeypatch)["details"]["large_files"]
        assert [f["file"] for f in large] == ["architecture.html"]


# ─── _worst_level ───────────────────────────────────────────────────


class TestWorstLevel:
    def test_all_ok(self):
        scanners = {
            "a": {"level": "ok"},
            "b": {"level": "ok"},
        }
        assert codehealth._worst_level(scanners) == "ok"

    def test_critical_wins(self):
        scanners = {
            "a": {"level": "ok"},
            "b": {"level": "critical"},
            "c": {"level": "warning"},
        }
        assert codehealth._worst_level(scanners) == "critical"

    def test_info_beats_ok(self):
        scanners = {
            "a": {"level": "ok"},
            "b": {"level": "info"},
        }
        assert codehealth._worst_level(scanners) == "info"

    def test_handles_malformed_entries(self):
        scanners = {
            "a": "not a dict",  # type: ignore
            "b": {"level": "warning"},
        }
        assert codehealth._worst_level(scanners) == "warning"


# ─── run_in_background guard ────────────────────────────────────────


class TestBackgroundRunGuard:
    def test_skips_when_already_running(self, ch_tmp, monkeypatch):
        # Manually set the running flag and confirm a second call is a no-op.
        monkeypatch.setattr(codehealth, "_running", True)
        assert codehealth.run_in_background() is False

    def test_maybe_run_on_boot_skips_fresh(self, ch_tmp, mocker):
        from datetime import datetime

        codehealth.save_state(
            {
                "finished_at": datetime.now().isoformat(timespec="seconds"),
                "scanners": {},
            }
        )
        spy = mocker.spy(codehealth, "run_in_background")
        assert codehealth.maybe_run_on_boot() is False
        assert spy.call_count == 0

    def test_maybe_run_on_boot_fires_when_stale(self, ch_tmp, mocker):
        codehealth.save_state({"finished_at": "2026-01-01T00:00:00", "scanners": {}})
        mock_thread = mocker.patch("codehealth.threading.Thread")
        result = codehealth.maybe_run_on_boot()
        assert result is True
        assert mock_thread.return_value.start.call_count == 1


# ─── Routes ─────────────────────────────────────────────────────────


class TestCodeHealthRoutes:
    def test_status_returns_empty_state_first_run(self, client, ch_tmp):
        r = client.get("/api/codehealth/status")
        assert r.status_code == 200
        data = r.get_json()
        assert data["ok"] is True
        assert data["state"] == {}
        assert data["is_stale"] is True
        assert data["is_running"] is False
        assert data["is_refreshing_coverage"] is False
        assert data["stale_days_threshold"] == codehealth.STALE_DAYS

    def test_status_returns_persisted_state(self, client, ch_tmp):
        payload = {
            "finished_at": "2026-05-26T10:00:00",
            "scanners": {"ruff": {"level": "ok", "count": 0}},
            "worst_level": "ok",
        }
        codehealth.save_state(payload)
        r = client.get("/api/codehealth/status")
        data = r.get_json()
        assert data["state"]["worst_level"] == "ok"

    def test_run_kicks_off_scan(self, client, ch_tmp, mocker):
        # Patch run_in_background so it returns True without actually
        # spawning a thread.
        mocker.patch("codehealth.run_in_background", return_value=True)
        r = client.post("/api/codehealth/run")
        assert r.status_code == 202
        data = r.get_json()
        assert data["ok"] is True
        assert data["started"] is True

    def test_run_conflict_when_already_running(self, client, ch_tmp, mocker):
        mocker.patch("codehealth.run_in_background", return_value=False)
        r = client.post("/api/codehealth/run")
        assert r.status_code == 409
        data = r.get_json()
        assert data["ok"] is False
        assert "already running" in data["error"]

    def test_status_exposes_scanner_registry_and_running_scanner(self, client, ch_tmp):
        r = client.get("/api/codehealth/status")
        data = r.get_json()
        # New fields for the per-card Run buttons (#53 follow-up).
        assert data["scanner_names"] == codehealth.scanner_names()
        assert "coverage" in data["scanner_names"]
        assert data["running_scanner"] is None  # idle on first run


# ─── Scanner registry + scan_one / scanner_names ────────────────────


class TestScannerRegistry:
    def test_scanner_names_returns_expected_order(self):
        assert codehealth.scanner_names() == ["coverage", "ruff", "secrets", "tech_debt"]

    def test_scanner_names_returns_a_copy(self):
        # Mutating the returned list must not corrupt the registry.
        names = codehealth.scanner_names()
        names.append("bogus")
        assert "bogus" not in codehealth.scanner_names()

    def test_scan_all_runs_every_registered_scanner(self, mocker):
        # Each scan_<name> is resolved via the module namespace, so
        # patching by attribute must be honoured by scan_all.
        for name in codehealth.scanner_names():
            mocker.patch(
                f"codehealth.scan_{name}",
                return_value={"ok": True, "level": "ok", "count": 0, "summary": name},
            )
        result = codehealth.scan_all()
        assert set(result["scanners"].keys()) == set(codehealth.scanner_names())
        assert result["worst_level"] == "ok"

    def test_scan_one_merges_into_existing_state(self, ch_tmp, mocker):
        # Seed a full prior scan with coverage at warning.
        codehealth.save_state(
            {
                "started_at": "2026-05-29T10:00:00",
                "finished_at": "2026-05-29T10:00:05",
                "worst_level": "warning",
                "scanners": {
                    "coverage": {"level": "warning", "count": 78, "summary": "78%"},
                    "ruff": {"level": "ok", "count": 0, "summary": "clean"},
                },
            }
        )
        mocker.patch(
            "codehealth.scan_ruff",
            return_value={"ok": True, "level": "ok", "count": 0, "summary": "still clean"},
        )
        merged = codehealth.scan_one("ruff")
        # Only ruff was re-run; coverage card is preserved untouched.
        assert merged["scanners"]["coverage"]["count"] == 78
        assert merged["scanners"]["ruff"]["summary"] == "still clean"
        # worst_level recomputed across the merged set (coverage still warning).
        assert merged["worst_level"] == "warning"
        # Persisted to disk.
        assert codehealth.load_state()["scanners"]["ruff"]["summary"] == "still clean"

    def test_scan_one_first_run_with_no_prior_state(self, ch_tmp, mocker):
        mocker.patch(
            "codehealth.scan_secrets",
            return_value={"ok": True, "level": "ok", "count": 0, "summary": "clean"},
        )
        merged = codehealth.scan_one("secrets")
        assert list(merged["scanners"].keys()) == ["secrets"]
        assert merged["worst_level"] == "ok"
        assert merged["finished_at"]

    def test_scan_one_unknown_name_raises_keyerror(self, ch_tmp):
        with pytest.raises(KeyError):
            codehealth.scan_one("bogus")

    def test_scan_one_recomputes_worst_level_downward(self, ch_tmp, mocker):
        # Prior secrets=critical; re-running it clean should drop worst_level.
        codehealth.save_state(
            {
                "finished_at": "2026-05-29T10:00:00",
                "worst_level": "critical",
                "scanners": {
                    "secrets": {"level": "critical", "count": 1, "summary": "leak"},
                    "ruff": {"level": "ok", "count": 0, "summary": "clean"},
                },
            }
        )
        mocker.patch(
            "codehealth.scan_secrets",
            return_value={"ok": True, "level": "ok", "count": 0, "summary": "clean"},
        )
        merged = codehealth.scan_one("secrets")
        assert merged["worst_level"] == "ok"


class TestRunOneInBackground:
    def test_unknown_scanner_raises_keyerror(self, ch_tmp):
        with pytest.raises(KeyError):
            codehealth.run_one_in_background("bogus")

    def test_skips_when_already_running(self, ch_tmp, monkeypatch):
        monkeypatch.setattr(codehealth, "_running", True)
        assert codehealth.run_one_in_background("ruff") is False

    def test_starts_thread_for_valid_scanner(self, ch_tmp, mocker):
        mock_thread = mocker.patch("codehealth.threading.Thread")
        assert codehealth.run_one_in_background("ruff") is True
        assert mock_thread.return_value.start.call_count == 1

    def test_run_one_and_save_clears_running_flag(self, ch_tmp, mocker):
        mocker.patch(
            "codehealth.scan_ruff",
            return_value={"ok": True, "level": "ok", "count": 0, "summary": "clean"},
        )
        codehealth._run_one_and_save("ruff")
        assert codehealth.is_running() is False
        assert codehealth.running_scanner() is None
        # Result was persisted.
        assert codehealth.load_state()["scanners"]["ruff"]["summary"] == "clean"

    def test_run_one_and_save_survives_scanner_crash(self, ch_tmp, mocker):
        mocker.patch("codehealth.scan_ruff", side_effect=RuntimeError("boom"))
        # Must not raise; must clear the guard so the UI isn't stuck.
        codehealth._run_one_and_save("ruff")
        assert codehealth.is_running() is False
        assert codehealth.running_scanner() is None


class TestRunOneRoute:
    def test_run_one_kicks_off_scanner(self, client, ch_tmp, mocker):
        mocker.patch("codehealth.run_one_in_background", return_value=True)
        r = client.post("/api/codehealth/run/ruff")
        assert r.status_code == 202
        data = r.get_json()
        assert data["ok"] is True
        assert data["started"] is True

    def test_run_one_unknown_scanner_returns_404(self, client, ch_tmp):
        r = client.post("/api/codehealth/run/bogus")
        assert r.status_code == 404
        data = r.get_json()
        assert data["ok"] is False
        assert "unknown scanner" in data["error"]

    def test_run_one_conflict_when_already_running(self, client, ch_tmp, mocker):
        mocker.patch("codehealth.run_one_in_background", return_value=False)
        r = client.post("/api/codehealth/run/secrets")
        assert r.status_code == 409
        data = r.get_json()
        assert data["ok"] is False
        assert "already running" in data["error"]

    def test_run_one_validates_before_spawning(self, client, ch_tmp, mocker):
        # An unknown scanner must 404 WITHOUT ever calling the runner.
        spy = mocker.patch("codehealth.run_one_in_background", return_value=True)
        client.post("/api/codehealth/run/bogus")
        assert spy.call_count == 0


# ─── Coverage refresh (PR-2 of #51) ─────────────────────────────────


class TestRefreshCoverage:
    def test_refresh_kicks_off_pytest_subprocess(self, ch_tmp, mocker):
        """The thread body should call pytest --cov against the repo."""
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = "all green"
        mock_proc.stderr = ""
        run_spy = mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        # Patch out the post-refresh scan_all so the test stays fast.
        mocker.patch("codehealth.run_in_background")
        codehealth._refresh_coverage_and_rescan()
        # Subprocess should have been invoked with pytest + --cov.
        assert run_spy.call_count == 1
        cmd = run_spy.call_args[0][0]
        assert "pytest" in " ".join(cmd)
        assert "--cov" in cmd
        # is_refreshing_coverage flag should be cleared after the body runs.
        assert codehealth.is_refreshing_coverage() is False
        last = codehealth.get_coverage_refresh_last_result()
        assert last is not None
        assert last["ok"] is True
        assert last["returncode"] == 0

    def test_refresh_pytest_failure_still_reports_ok(self, ch_tmp, mocker):
        """pytest exit 1 means tests failed but .coverage was still
        written -- the refresh achieved its goal. ok should still be True."""
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 1
        mock_proc.stdout = "1 failed"
        mock_proc.stderr = ""
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        mocker.patch("codehealth.run_in_background")
        codehealth._refresh_coverage_and_rescan()
        last = codehealth.get_coverage_refresh_last_result()
        assert last["ok"] is True
        assert last["returncode"] == 1

    def test_refresh_internal_error_returns_failure(self, ch_tmp, mocker):
        """Exit codes other than 0/1/5 are real failures (e.g. 2 =
        interrupted, 3 = internal error). Report ok=False."""
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 3
        mock_proc.stdout = ""
        mock_proc.stderr = "internal error"
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        mocker.patch("codehealth.run_in_background")
        codehealth._refresh_coverage_and_rescan()
        last = codehealth.get_coverage_refresh_last_result()
        assert last["ok"] is False
        assert "pytest returned 3" in last["error"]
        assert "internal error" in last["stderr_tail"]

    def test_refresh_timeout_reports_failure(self, ch_tmp, mocker):
        mocker.patch(
            "codehealth.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="pytest", timeout=600),
        )
        mocker.patch("codehealth.run_in_background")
        codehealth._refresh_coverage_and_rescan()
        last = codehealth.get_coverage_refresh_last_result()
        assert last["ok"] is False
        assert "timeout" in last["error"].lower()

    def test_refresh_triggers_followup_scan_all(self, ch_tmp, mocker):
        """After pytest exits, the refresh worker fires a scan_all so
        all 4 cards re-render with the fresh data in one shot."""
        mock_proc = mocker.MagicMock()
        mock_proc.returncode = 0
        mock_proc.stdout = ""
        mock_proc.stderr = ""
        mocker.patch("codehealth.subprocess.run", return_value=mock_proc)
        run_spy = mocker.patch("codehealth.run_in_background")
        codehealth._refresh_coverage_and_rescan()
        assert run_spy.call_count == 1, "scan_all must fire after pytest completes"

    def test_refresh_in_background_skips_when_already_running(self, ch_tmp, monkeypatch):
        monkeypatch.setattr(codehealth, "_coverage_refresh_running", True)
        assert codehealth.refresh_coverage_in_background() is False

    def test_refresh_route_returns_202(self, client, ch_tmp, mocker):
        mocker.patch("codehealth.refresh_coverage_in_background", return_value=True)
        r = client.post("/api/codehealth/refresh-coverage")
        assert r.status_code == 202
        data = r.get_json()
        assert data["ok"] is True
        assert data["started"] is True

    def test_refresh_route_returns_409_when_in_flight(self, client, ch_tmp, mocker):
        mocker.patch("codehealth.refresh_coverage_in_background", return_value=False)
        r = client.post("/api/codehealth/refresh-coverage")
        assert r.status_code == 409
        data = r.get_json()
        assert data["ok"] is False
        assert "already running" in data["error"]

    def test_status_exposes_refresh_flag(self, client, ch_tmp, mocker):
        mocker.patch("codehealth.is_refreshing_coverage", return_value=True)
        r = client.get("/api/codehealth/status")
        data = r.get_json()
        assert data["is_refreshing_coverage"] is True


# ─── Backlog auto-append (PR-2 sub-task B, 2026-05-27) ──────────────


# Minimal real-shape backlog skeleton -- the appender inserts before
# the "**Priority key:**" anchor so we mimic that section verbatim.
_BACKLOG_SKELETON = """# Project Backlog

### Backlog

| # | Feature | Effort | Priority |
|---|---------|--------|----------|
| 50 | **Existing feature row** | Medium | P1 |
| 51 | **Another existing row** | Small | P2 |

**Priority key:** P0 = do next, P1 = high value, P2 = nice to have
"""


class TestFindingsToBacklogEntries:
    @pytest.mark.parametrize("level", ["warning", "critical"])
    def test_low_coverage_never_emits(self, level):
        """A sub-gate reading is a partial test run (the gate blocks real
        drops at commit), so it must not file a backlog row -- 2026-10-25
        filed a bogus P0 "coverage at 12%"."""
        scan = {
            "scanners": {
                "coverage": {"level": level, "count": 12, "is_stale": False, "likely_partial": True},
                "ruff": {"details": []},
                "secrets": {"level": "ok", "count": 0},
                "tech_debt": {"details": {"large_files": []}},
            }
        }
        assert codehealth.findings_to_backlog_entries(scan) == []

    def test_stale_coverage_does_not_emit(self):
        """Don't add backlog rows from a historical/stale coverage
        reading -- the user's already-shipped fix might have moved
        the % since."""
        scan = {
            "scanners": {
                "coverage": {"level": "warning", "count": 57, "is_stale": True},
                "ruff": {"details": []},
                "secrets": {"level": "ok"},
                "tech_debt": {"details": {}},
            }
        }
        entries = codehealth.findings_to_backlog_entries(scan)
        assert entries == []

    def test_ruff_security_emits_critical_p0(self):
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {
                    "details": [
                        {
                            "code": "S105",
                            "message": "hardcoded password",
                            "file": "auth.py",
                            "line": 42,
                        }
                    ]
                },
                "secrets": {"level": "ok"},
                "tech_debt": {"details": {}},
            }
        }
        entries = codehealth.findings_to_backlog_entries(scan)
        assert len(entries) == 1
        assert entries[0]["category"] == "Security"
        assert entries[0]["priority"] == "P0"
        assert "S105" in entries[0]["title"]

    def test_ruff_correctness_emits_warning_p1(self):
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {
                    "details": [
                        {
                            "code": "F401",
                            "message": "unused import 'foo'",
                            "file": "x.py",
                            "line": 1,
                        }
                    ]
                },
                "secrets": {"level": "ok"},
                "tech_debt": {"details": {}},
            }
        }
        entries = codehealth.findings_to_backlog_entries(scan)
        assert len(entries) == 1
        assert entries[0]["category"] == "Code Bug"
        assert entries[0]["priority"] == "P1"

    def test_ruff_modernisation_no_individual_rows(self):
        """UP/PIE/SIM-class findings must NOT emit per-finding rows --
        they're style fixes, not bugs (they get rolled up separately)."""
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {
                    "details": [
                        {"code": "UP038", "message": "...", "file": "x.py", "line": 1},
                        {"code": "PIE810", "message": "...", "file": "y.py", "line": 2},
                    ],
                    "by_prefix": {"UP": 1, "PIE": 1},
                },
                "secrets": {"level": "ok"},
                "tech_debt": {"details": {}},
            }
        }
        entries = codehealth.findings_to_backlog_entries(scan)
        assert [e for e in entries if e.get("source") == "ruff"] == []

    def test_ruff_style_findings_emit_single_rollup(self):
        """User feedback 2026-05-27: card showed 10 UP findings but
        zero in the backlog because the per-finding filter skipped
        them. Fix: ONE consolidated rollup row covers the batch."""
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {
                    "details": [{"code": "UP038", "message": "...", "file": "x.py", "line": 1}],
                    "by_prefix": {"UP": 10},
                },
                "secrets": {"level": "ok"},
                "tech_debt": {"details": {}},
            }
        }
        entries = codehealth.findings_to_backlog_entries(scan)
        rollups = [e for e in entries if e.get("source") == "ruff_style"]
        assert len(rollups) == 1
        r = rollups[0]
        assert r["priority"] == "P2"
        assert r["severity"] == "info"
        assert "10" in r["title"]
        assert "UP=10" in r["title"]
        assert "ruff check --fix --unsafe-fixes" in r["body"]

    def test_ruff_style_rollup_fingerprint_changes_with_count(self):
        """When the count changes (user fixed some), a NEW rollup row
        gets emitted so the user sees progress in the backlog rather
        than the old row that's now wrong."""
        scan_10 = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {"details": [], "by_prefix": {"UP": 10}},
                "secrets": {"level": "ok"},
                "tech_debt": {"details": {}},
            }
        }
        scan_5 = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {"details": [], "by_prefix": {"UP": 5}},
                "secrets": {"level": "ok"},
                "tech_debt": {"details": {}},
            }
        }
        e10 = next(e for e in codehealth.findings_to_backlog_entries(scan_10) if e.get("source") == "ruff_style")
        e5 = next(e for e in codehealth.findings_to_backlog_entries(scan_5) if e.get("source") == "ruff_style")
        assert e10["fingerprint"] != e5["fingerprint"]

    def test_ruff_no_style_findings_no_rollup(self):
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {"details": [], "by_prefix": {}},
                "secrets": {"level": "ok"},
                "tech_debt": {"details": {}},
            }
        }
        entries = codehealth.findings_to_backlog_entries(scan)
        assert [e for e in entries if e.get("source") == "ruff_style"] == []

    def test_ruff_mixed_per_finding_and_rollup_coexist(self):
        """An F-class bug + a batch of UP findings -> both surface:
        one per-finding row + one rollup row."""
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {
                    "details": [{"code": "F401", "message": "unused", "file": "a.py", "line": 1}],
                    "by_prefix": {"F": 1, "UP": 10},
                },
                "secrets": {"level": "ok"},
                "tech_debt": {"details": {}},
            }
        }
        entries = codehealth.findings_to_backlog_entries(scan)
        sources = [e["source"] for e in entries]
        assert sources.count("ruff") == 1
        assert sources.count("ruff_style") == 1

    def test_secrets_critical_emits_p0(self):
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {"details": []},
                "secrets": {"level": "critical", "count": 3},
                "tech_debt": {"details": {}},
            }
        }
        entries = codehealth.findings_to_backlog_entries(scan)
        assert len(entries) == 1
        assert entries[0]["category"] == "Security"
        assert entries[0]["priority"] == "P0"
        assert "3" in entries[0]["title"]

    def test_secrets_clean_emits_nothing(self):
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {"details": []},
                "secrets": {"level": "ok", "count": 0},
                "tech_debt": {"details": {}},
            }
        }
        assert codehealth.findings_to_backlog_entries(scan) == []

    def test_large_files_emit_info_p2(self):
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {"details": []},
                "secrets": {"level": "ok"},
                "tech_debt": {
                    "details": {
                        "large_files": [
                            {"file": "huge.py", "lines": 12000},
                            {"file": "big.html", "lines": 5500},
                        ]
                    }
                },
            }
        }
        entries = codehealth.findings_to_backlog_entries(scan)
        assert len(entries) == 2
        assert all(e["priority"] == "P2" for e in entries)
        assert all(e["category"] == "Tech Debt" for e in entries)
        assert "huge.py" in entries[0]["title"]
        assert "12,000" in entries[0]["title"]

    def test_fingerprint_is_stable_across_calls(self):
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {"details": []},
                "secrets": {"level": "critical", "count": 1},
                "tech_debt": {"details": {}},
            }
        }
        e1 = codehealth.findings_to_backlog_entries(scan)
        e2 = codehealth.findings_to_backlog_entries(scan)
        assert e1[0]["fingerprint"] == e2[0]["fingerprint"]
        # Different inputs -> different fingerprints.
        scan2 = dict(scan)
        scan2["scanners"] = dict(scan["scanners"])
        scan2["scanners"]["secrets"] = {"level": "critical", "count": 2}
        e3 = codehealth.findings_to_backlog_entries(scan2)
        assert e1[0]["fingerprint"] != e3[0]["fingerprint"]


class TestAppendFindingsToBacklog:
    def _setup_backlog(self, ch_tmp):
        ch_tmp["backlog"].write_text(_BACKLOG_SKELETON, encoding="utf-8")

    def test_appends_new_rows_before_priority_key(self, ch_tmp):
        self._setup_backlog(ch_tmp)
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {"details": []},
                "secrets": {"level": "critical", "count": 1},
                "tech_debt": {"details": {}},
            }
        }
        result = codehealth.append_findings_to_backlog(scan)
        assert result["ok"] is True
        assert result["appended"] == 1
        # Tracked BACKLOG.md is never written -- rows land in the inbox.
        assert ch_tmp["backlog"].read_text(encoding="utf-8") == _BACKLOG_SKELETON
        text = ch_tmp["inbox"].read_text(encoding="utf-8")
        # New row should appear BEFORE the priority key line.
        new_row_idx = text.find("Scan finding")
        priority_idx = text.find("**Priority key:**")
        assert new_row_idx != -1
        assert priority_idx != -1
        assert new_row_idx < priority_idx
        # Next number continues from BACKLOG.md: 52 (max existing was 51).
        assert "| 52 |" in text

    def test_dedup_skips_already_emitted_findings(self, ch_tmp):
        self._setup_backlog(ch_tmp)
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {"details": []},
                "secrets": {"level": "critical", "count": 1},
                "tech_debt": {"details": {}},
            }
        }
        r1 = codehealth.append_findings_to_backlog(scan)
        r2 = codehealth.append_findings_to_backlog(scan)
        assert r1["appended"] == 1
        assert r2["appended"] == 0
        assert r2["skipped"] == 1
        # Inbox should have exactly ONE auto-row, not two.
        text = ch_tmp["inbox"].read_text(encoding="utf-8")
        assert text.count("Scan finding") == 1

    def test_missing_inbox_is_created_from_template(self, ch_tmp):
        # Neither BACKLOG.md nor the inbox exists (fresh checkout).
        result = codehealth.append_findings_to_backlog(
            {
                "scanners": {
                    "coverage": {"level": "ok"},
                    "ruff": {"details": []},
                    "secrets": {"level": "critical", "count": 1},
                    "tech_debt": {"details": {}},
                }
            }
        )
        assert result["ok"] is True
        assert result["appended"] == 1
        assert result["backlog_path"] == str(ch_tmp["inbox"])
        text = ch_tmp["inbox"].read_text(encoding="utf-8")
        assert text.startswith("# Backlog inbox (untracked)")
        assert "| 100 |" in text  # no numbered rows anywhere -> default start
        assert not ch_tmp["backlog"].exists()

    def test_rows_stay_inside_the_inbox_table(self, ch_tmp):
        """Rows go above the blank line before **Priority key:**, so on
        GitHub they render as part of the table, and later appends follow them."""
        codehealth.append_findings_to_backlog(
            {
                "scanners": {
                    "coverage": {"level": "ok"},
                    "ruff": {"details": []},
                    "secrets": {"level": "critical", "count": 1},
                    "tech_debt": {"details": {}},
                }
            }
        )
        codehealth.append_findings_to_backlog(
            {
                "scanners": {
                    "coverage": {"level": "ok"},
                    "ruff": {"details": [{"code": "F401", "message": "x", "file": "a.py", "line": 1}]},
                    "secrets": {"level": "ok"},
                    "tech_debt": {"details": {}},
                }
            }
        )
        lines = ch_tmp["inbox"].read_text(encoding="utf-8").splitlines()
        sep = next(i for i, ln in enumerate(lines) if ln.startswith("|---"))
        assert lines[sep + 1].startswith("| 100 |")
        assert lines[sep + 2].startswith("| 101 |")
        assert lines[sep + 3] == ""
        assert lines[sep + 4].startswith("**Priority key:**")

    def test_numbering_continues_across_backlog_and_inbox(self, ch_tmp):
        self._setup_backlog(ch_tmp)  # BACKLOG.md has rows 50, 51
        codehealth.append_findings_to_backlog(
            {
                "scanners": {
                    "coverage": {"level": "ok"},
                    "ruff": {"details": []},
                    "secrets": {"level": "critical", "count": 1},
                    "tech_debt": {"details": {}},
                }
            }
        )
        r2 = codehealth.append_findings_to_backlog(
            {
                "scanners": {
                    "coverage": {"level": "ok"},
                    "ruff": {"details": [{"code": "F401", "message": "x", "file": "a.py", "line": 1}]},
                    "secrets": {"level": "ok"},
                    "tech_debt": {"details": {}},
                }
            }
        )
        assert r2["appended"] == 1
        text = ch_tmp["inbox"].read_text(encoding="utf-8")
        assert "| 52 |" in text
        assert "| 53 |" in text

    def test_unwritable_inbox_returns_error_no_crash(self, ch_tmp, mocker):
        mocker.patch("codehealth.ensure_backlog_inbox", side_effect=OSError("read-only"))
        result = codehealth.append_findings_to_backlog(
            {
                "scanners": {
                    "coverage": {"level": "ok"},
                    "ruff": {"details": []},
                    "secrets": {"level": "critical", "count": 1},
                    "tech_debt": {"details": {}},
                }
            }
        )
        assert result["ok"] is False
        assert "read-only" in result["error"]
        assert result["appended"] == 0

    def test_no_findings_returns_ok_with_zero_appended(self, ch_tmp):
        self._setup_backlog(ch_tmp)
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {"details": []},
                "secrets": {"level": "ok"},
                "tech_debt": {"details": {}},
            }
        }
        result = codehealth.append_findings_to_backlog(scan)
        assert result["ok"] is True
        assert result["appended"] == 0

    def test_multiple_findings_get_sequential_numbers(self, ch_tmp):
        self._setup_backlog(ch_tmp)
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {
                    "details": [
                        {"code": "S105", "message": "hp", "file": "a.py", "line": 1},
                        {"code": "F401", "message": "ui", "file": "b.py", "line": 2},
                    ]
                },
                "secrets": {"level": "critical", "count": 1},
                "tech_debt": {"details": {}},
            }
        }
        result = codehealth.append_findings_to_backlog(scan)
        assert result["appended"] == 3
        text = ch_tmp["inbox"].read_text(encoding="utf-8")
        # Existing rows 50, 51 -- new ones should be 52, 53, 54.
        assert "| 52 |" in text
        assert "| 53 |" in text
        assert "| 54 |" in text

    def test_reset_emitted_allows_re_append(self, ch_tmp):
        self._setup_backlog(ch_tmp)
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {"details": []},
                "secrets": {"level": "critical", "count": 1},
                "tech_debt": {"details": {}},
            }
        }
        codehealth.append_findings_to_backlog(scan)
        codehealth.reset_emitted_fingerprints()
        # After reset, same scan should re-emit.
        result = codehealth.append_findings_to_backlog(scan)
        assert result["appended"] == 1

    def test_backlog_no_priority_key_anchor_falls_back_to_append(self, ch_tmp):
        """If the user has moved/removed the **Priority key:** anchor,
        the function should still succeed -- append at the end of the file."""
        ch_tmp["inbox"].write_text("| 1 | foo | Small | P0 |\n", encoding="utf-8")
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {"details": []},
                "secrets": {"level": "critical", "count": 1},
                "tech_debt": {"details": {}},
            }
        }
        result = codehealth.append_findings_to_backlog(scan)
        assert result["ok"] is True
        assert result["appended"] == 1
        text = ch_tmp["inbox"].read_text(encoding="utf-8")
        assert "Scan finding" in text
        assert "| 2 |" in text


class TestEmittedFingerprintPersistence:
    def test_load_missing_returns_empty_set(self, ch_tmp):
        assert codehealth.load_emitted_fingerprints() == set()

    def test_save_and_load_round_trip(self, ch_tmp):
        fps = {"aaa111", "bbb222", "ccc333"}
        codehealth.save_emitted_fingerprints(fps)
        assert codehealth.load_emitted_fingerprints() == fps

    def test_load_malformed_returns_empty_set(self, ch_tmp):
        ch_tmp["emitted"].write_text("{not json", encoding="utf-8")
        assert codehealth.load_emitted_fingerprints() == set()

    def test_reset_wipes_state(self, ch_tmp):
        codehealth.save_emitted_fingerprints({"aaa"})
        codehealth.reset_emitted_fingerprints()
        assert codehealth.load_emitted_fingerprints() == set()


class TestResetEmittedRoute:
    def test_post_returns_200_and_clears(self, client, ch_tmp):
        codehealth.save_emitted_fingerprints({"abc"})
        r = client.post("/api/codehealth/reset-emitted")
        assert r.status_code == 200
        assert r.get_json()["ok"] is True
        assert codehealth.load_emitted_fingerprints() == set()


class TestRunAndSaveAppendsToBacklog:
    """Integration test: scan_all() -> save_state() -> append_findings_
    to_backlog() should chain through _run_and_save without raising."""

    def test_run_and_save_appends_findings(self, ch_tmp, mocker):
        # Mock scan_all to return a single warning finding.
        mocker.patch(
            "codehealth.scan_all",
            return_value={
                "started_at": "2026-05-27T20:00:00",
                "finished_at": "2026-05-27T20:00:05",
                "worst_level": "warning",
                "scanners": {
                    "coverage": {"level": "ok"},
                    "ruff": {"details": [{"code": "F401", "message": "x", "file": "a.py", "line": 1}]},
                    "secrets": {"level": "critical", "count": 1},
                    "tech_debt": {"details": {}},
                },
            },
        )
        ch_tmp["backlog"].write_text(_BACKLOG_SKELETON, encoding="utf-8")
        codehealth._run_and_save()
        text = ch_tmp["inbox"].read_text(encoding="utf-8")
        assert "Scan finding" in text
        assert "F401" in text

    def test_run_and_save_survives_missing_backlog(self, ch_tmp, mocker):
        """If the backlog file is missing (different machine, etc.),
        the scan must still complete + persist state -- append failure
        is non-fatal."""
        mocker.patch(
            "codehealth.scan_all",
            return_value={
                "scanners": {
                    "coverage": {"level": "ok"},
                    "ruff": {"details": []},
                    "secrets": {"level": "critical", "count": 1},
                    "tech_debt": {"details": {}},
                },
            },
        )
        # Inbox can't be written -- function should swallow the error.
        mocker.patch("codehealth.ensure_backlog_inbox", side_effect=OSError("read-only"))
        codehealth._run_and_save()
        # State got persisted despite backlog miss.
        state = codehealth.load_state()
        assert state.get("scanners", {}).get("secrets", {}).get("level") == "critical"


class TestCoverageGateScope:
    """Tech-debt #65 (2026-10-10): the --cov-fail-under gate listed seven
    modules by name, so every module added later (baseline, backup,
    dashboard, maintenance, the crash bundle...) was neither measured nor
    gated. The gate must measure the whole repo (pyproject [tool.coverage]
    source/omit decide what is in scope)."""

    def _addopts(self):
        import tomllib
        from pathlib import Path

        cfg = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8"))
        return cfg["tool"]["pytest"]["ini_options"]["addopts"]

    def test_gate_measures_the_whole_repo_not_a_module_list(self):
        assert [a for a in self._addopts() if a.startswith("--cov=")] == ["--cov=."]

    def test_gate_still_fails_under_80(self):
        assert "--cov-fail-under=80" in self._addopts()


class TestTechDebtBlindSpots:
    """Tech-debt #68 (2026-10-10): the scanner walked only .py/.html, so the
    11,000-line static/js/app.js was invisible after the JS moved out of
    index.html (#55); and a large-file finding's fingerprint was just the
    file name, so windesktopmgr.py regrowing 4,995 -> 5,471 lines after #54
    closed was never filed again."""

    def _scan(self, ch_tmp, monkeypatch):
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(ch_tmp["tmp"]))
        return codehealth.scan_tech_debt()

    def test_large_js_and_css_files_are_flagged(self, ch_tmp, monkeypatch):
        (ch_tmp["tmp"] / "static").mkdir()
        (ch_tmp["tmp"] / "static" / "app.js").write_text("let x = 1;\n" * 6000)
        (ch_tmp["tmp"] / "static" / "app.css").write_text("a{}\n" * 5200)
        large = {f["file"].replace("\\", "/") for f in self._scan(ch_tmp, monkeypatch)["details"]["large_files"]}
        assert large == {"static/app.js", "static/app.css"}

    def test_todo_markers_in_js_are_counted(self, ch_tmp, monkeypatch):
        (ch_tmp["tmp"] / "app.js").write_text("// TODO wire this up\nlet x = 1;\n")
        assert self._scan(ch_tmp, monkeypatch)["count"] == 1

    def test_minified_vendor_bundles_are_ignored(self, ch_tmp, monkeypatch):
        (ch_tmp["tmp"] / "lib.min.js").write_text("x\n" * 9000)
        assert self._scan(ch_tmp, monkeypatch)["details"]["large_files"] == []

    @staticmethod
    def _entry(fname, lines):
        scan = {
            "scanners": {
                "coverage": {"level": "ok"},
                "ruff": {"details": []},
                "secrets": {"level": "ok"},
                "tech_debt": {"details": {"large_files": [{"file": fname, "lines": lines}]}},
            }
        }
        [entry] = codehealth.findings_to_backlog_entries(scan)
        return entry

    def test_regrowth_past_the_next_thousand_lines_is_a_new_finding(self):
        # Filed at 5,4xx; the file was later split, then grew back to 6,1xx.
        assert (
            self._entry("windesktopmgr.py", 5471)["fingerprint"] != self._entry("windesktopmgr.py", 6120)["fingerprint"]
        )

    def test_small_drift_within_a_thousand_lines_is_not_refiled(self):
        assert self._entry("app.js", 11089)["fingerprint"] == self._entry("app.js", 11420)["fingerprint"]


# ─── Backlog #52: schedule, history, dashboard concern ──────────────


def _state(finished_at, worst="ok", **scanners):
    return {
        "finished_at": finished_at,
        "worst_level": worst,
        "scanners": scanners or {"ruff": {"ok": True, "level": "ok", "count": 0, "summary": "Clean"}},
    }


class TestSchedule:
    def test_default_is_weekly(self, ch_tmp):
        assert codehealth.load_schedule() == "weekly"

    def test_save_and_load_round_trip(self, ch_tmp):
        assert codehealth.save_schedule("daily") is True
        assert codehealth.load_schedule() == "daily"

    def test_unknown_choice_rejected(self, ch_tmp):
        with pytest.raises(ValueError):
            codehealth.save_schedule("hourly")
        assert not ch_tmp["schedule"].exists()

    def test_corrupt_or_unknown_file_falls_back_to_default(self, ch_tmp):
        ch_tmp["schedule"].write_text("{not json", encoding="utf-8")
        assert codehealth.load_schedule() == "weekly"
        ch_tmp["schedule"].write_text(json.dumps({"schedule": "hourly"}), encoding="utf-8")
        assert codehealth.load_schedule() == "weekly"
        ch_tmp["schedule"].write_text(json.dumps(["daily"]), encoding="utf-8")
        assert codehealth.load_schedule() == "weekly"

    def test_schedule_days(self):
        assert [codehealth.schedule_days(c) for c in ("daily", "weekly", "monthly", "off")] == [1, 7, 30, None]


class TestIsDue:
    def _ago(self, days):
        return (codehealth.datetime.now() - codehealth.timedelta(days=days)).isoformat(timespec="seconds")

    def test_off_is_never_due(self):
        assert codehealth.is_due({}, "off") is False
        assert codehealth.is_due(_state(self._ago(400)), "off") is False

    def test_never_scanned_is_due(self):
        assert codehealth.is_due({}, "weekly") is True

    def test_due_only_past_the_interval(self):
        state = _state(self._ago(3))
        assert codehealth.is_due(state, "daily") is True
        assert codehealth.is_due(state, "weekly") is False
        assert codehealth.is_due(_state(self._ago(8)), "weekly") is True
        assert codehealth.is_due(_state(self._ago(8)), "monthly") is False


class TestScheduledRun:
    def test_runs_when_due(self, ch_tmp, mocker):
        run = mocker.patch("codehealth.run_in_background", return_value=True)
        assert codehealth.maybe_run_scheduled() is True
        run.assert_called_once()

    def test_skips_when_off(self, ch_tmp, mocker):
        codehealth.save_schedule("off")
        run = mocker.patch("codehealth.run_in_background")
        assert codehealth.maybe_run_scheduled() is False
        assert codehealth.maybe_run_on_boot() is False
        run.assert_not_called()

    def test_skips_when_fresh(self, ch_tmp, mocker):
        codehealth.save_state(_state(codehealth._now_iso()))
        run = mocker.patch("codehealth.run_in_background")
        assert codehealth.maybe_run_on_boot() is False
        run.assert_not_called()

    def test_scheduler_loop_ticks_and_survives_errors(self, mocker):
        stop = codehealth.threading.Event()
        calls = []

        def tick():
            calls.append(1)
            if len(calls) == 2:
                stop.set()
            raise RuntimeError("boom")

        mocker.patch("codehealth.maybe_run_scheduled", side_effect=tick)
        mocker.patch.object(stop, "wait", side_effect=lambda _t: stop.is_set())
        codehealth._scheduler_loop(stop)
        assert len(calls) == 2

    def test_start_scheduler_only_once(self, mocker, monkeypatch):
        monkeypatch.setattr(codehealth, "_scheduler_started", False)
        thread = mocker.patch("codehealth.threading.Thread")
        assert codehealth.start_scheduler() is True
        assert codehealth.start_scheduler() is False
        thread.assert_called_once()
        assert thread.call_args.kwargs["name"] == "CodeHealthScheduler"
        assert thread.call_args.kwargs["daemon"] is True


class TestHistory:
    def test_missing_or_corrupt_history_is_empty(self, ch_tmp):
        assert codehealth.load_history() == []
        ch_tmp["history"].write_text("{oops", encoding="utf-8")
        assert codehealth.load_history() == []
        ch_tmp["history"].write_text(json.dumps({"not": "a list"}), encoding="utf-8")
        assert codehealth.load_history() == []

    def test_record_keeps_level_and_count_only(self, ch_tmp):
        state = _state(
            "2026-10-25T12:00:00",
            "warning",
            ruff={"ok": True, "level": "warning", "count": 3, "summary": "3 findings", "details": [{"x": 1}]},
        )
        assert codehealth.record_history(state) is True
        [entry] = codehealth.load_history()
        assert entry == {
            "finished_at": "2026-10-25T12:00:00",
            "worst_level": "warning",
            "scanners": {"ruff": {"level": "warning", "count": 3, "ok": True}},
        }

    def test_record_caps_at_history_max(self, ch_tmp, monkeypatch):
        monkeypatch.setattr(codehealth, "HISTORY_MAX", 3)
        for i in range(5):
            codehealth.record_history(_state(f"2026-10-2{i}T00:00:00"))
        assert [h["finished_at"][:10] for h in codehealth.load_history()] == [
            "2026-10-22",
            "2026-10-23",
            "2026-10-24",
        ]

    def test_state_without_scanners_is_not_recorded(self, ch_tmp):
        assert codehealth.record_history({}) is False
        assert codehealth.record_history({"scanners": {}}) is False
        assert codehealth.load_history() == []

    def test_full_scan_appends_history(self, ch_tmp, mocker):
        mocker.patch("codehealth.scan_all", return_value=_state("2026-10-25T12:00:00"))
        mocker.patch("codehealth.append_findings_to_backlog", return_value={})
        codehealth._run_and_save()
        assert len(codehealth.load_history()) == 1

    def test_single_scanner_run_appends_history(self, ch_tmp, mocker):
        mocker.patch(
            "codehealth.scan_ruff",
            return_value={"ok": True, "level": "ok", "count": 0, "summary": "Clean"},
        )
        mocker.patch("codehealth.append_findings_to_backlog", return_value={})
        codehealth._run_one_and_save("ruff")
        [entry] = codehealth.load_history()
        assert entry["scanners"]["ruff"]["count"] == 0


class TestDashboardConcerns:
    def test_critical_state_gives_one_concern(self, ch_tmp):
        state = _state(
            "2026-10-25T12:00:00",
            "critical",
            secrets={"ok": True, "level": "critical", "count": 2, "summary": "2 potential secrets"},
            ruff={"ok": True, "level": "ok", "count": 0, "summary": "Clean"},
        )
        [c] = codehealth.dashboard_concerns(state)
        assert c["level"] == "critical"
        assert c["tab"] == "utilities"
        assert "secrets: 2 potential secrets" in c["detail"]
        assert "ruff" not in c["detail"]

    @pytest.mark.parametrize("level", ["ok", "info", "warning"])
    def test_non_critical_gives_nothing(self, level):
        assert codehealth.dashboard_concerns(_state("2026-10-25T12:00:00", level)) == []

    def test_reads_saved_state_when_none_given(self, ch_tmp):
        assert codehealth.dashboard_concerns() == []
        codehealth.save_state(_state("2026-10-25T12:00:00", "critical"))
        assert len(codehealth.dashboard_concerns()) == 1

    def test_critical_without_detail_still_explains(self):
        [c] = codehealth.dashboard_concerns({"worst_level": "critical", "scanners": {}})
        assert c["detail"]


class TestScheduleAndHistoryRoutes:
    def test_status_reports_schedule(self, client, ch_tmp):
        codehealth.save_schedule("monthly")
        data = client.get("/api/codehealth/status").get_json()
        assert data["schedule"] == "monthly"
        assert data["schedule_choices"] == ["daily", "weekly", "monthly", "off"]
        assert data["stale_days_threshold"] == 30

    def test_status_stale_threshold_falls_back_when_off(self, client, ch_tmp):
        codehealth.save_schedule("off")
        assert client.get("/api/codehealth/status").get_json()["stale_days_threshold"] == codehealth.STALE_DAYS

    def test_set_schedule(self, client, ch_tmp):
        resp = client.post("/api/codehealth/schedule", json={"schedule": "daily"})
        assert resp.status_code == 200
        assert resp.get_json() == {"ok": True, "schedule": "daily"}
        assert codehealth.load_schedule() == "daily"

    def test_set_schedule_missing_field(self, client, ch_tmp):
        resp = client.post("/api/codehealth/schedule", json={})
        assert resp.status_code == 400
        assert "schedule" in resp.get_json()["error"]

    def test_set_schedule_unknown_value(self, client, ch_tmp):
        resp = client.post("/api/codehealth/schedule", json={"schedule": "hourly"})
        assert resp.status_code == 400
        assert codehealth.load_schedule() == "weekly"

    def test_set_schedule_save_failure(self, client, ch_tmp, mocker):
        mocker.patch("codehealth.save_schedule", return_value=False)
        assert client.post("/api/codehealth/schedule", json={"schedule": "daily"}).status_code == 500

    def test_history_route(self, client, ch_tmp):
        assert client.get("/api/codehealth/history").get_json() == {"ok": True, "history": []}
        codehealth.record_history(_state("2026-10-25T12:00:00"))
        history = client.get("/api/codehealth/history").get_json()["history"]
        assert len(history) == 1


class TestCoverageGate:
    def _pyproject(self, tmp_path, monkeypatch, text):
        (tmp_path / "pyproject.toml").write_text(text, encoding="utf-8")
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(tmp_path))

    def test_reads_the_real_repo_gate(self):
        assert codehealth.coverage_gate() == 80

    def test_reads_list_addopts(self, tmp_path, monkeypatch):
        self._pyproject(
            tmp_path, monkeypatch, '[tool.pytest.ini_options]\naddopts = ["--cov=.", "--cov-fail-under=85"]\n'
        )
        assert codehealth.coverage_gate() == 85

    def test_reads_string_addopts(self, tmp_path, monkeypatch):
        self._pyproject(tmp_path, monkeypatch, '[tool.pytest.ini_options]\naddopts = "-q --cov-fail-under=75.5"\n')
        assert codehealth.coverage_gate() == 75

    @pytest.mark.parametrize(
        "text",
        [
            '[tool.pytest.ini_options]\naddopts = ["-q"]\n',
            "[tool.other]\nx = 1\n",
            "not = = toml",
            '[tool.pytest.ini_options]\naddopts = ["--cov-fail-under=lots"]\n',
        ],
    )
    def test_falls_back_to_default(self, tmp_path, monkeypatch, text):
        self._pyproject(tmp_path, monkeypatch, text)
        assert codehealth.coverage_gate() == codehealth.COVERAGE_GATE_DEFAULT

    def test_missing_pyproject_falls_back(self, tmp_path, monkeypatch):
        monkeypatch.setattr(codehealth, "_REPO_ROOT", str(tmp_path))
        assert codehealth.coverage_gate() == codehealth.COVERAGE_GATE_DEFAULT
