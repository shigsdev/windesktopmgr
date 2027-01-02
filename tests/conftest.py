"""
conftest.py — shared pytest fixtures for WinDesktopMgr tests.

Key design decisions:
- Caches (bsod, event, startup, process, services) are only loaded from disk
  inside `if __name__ == "__main__":`, so importing the module gives us clean
  empty dicts — no file-system dependency during tests.
- Background worker threads are also only started in that same block, so the
  test run is entirely single-threaded.
- The autouse `reset_globals` fixture wipes all mutable module-level state
  between every test, preventing bleed-through.
"""

import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass

# Make sure the project root is on sys.path so `import windesktopmgr` works
# regardless of where pytest is invoked from.
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# Give this project its own pytest temp root. The shared default
# (%TEMP%/pytest-of-<user>) holds a broken `pytest-current` link on the dev
# machine that a normal process can't read or delete; pytest then dies at
# teardown with WinError 5 and exits 1 even when every test passed, which
# fails the pre-commit and pre-push hooks. An explicit setting still wins.
if "PYTEST_DEBUG_TEMPROOT" not in os.environ:
    _temproot = os.path.join(tempfile.gettempdir(), "windesktopmgr-pytest")
    os.makedirs(_temproot, exist_ok=True)
    os.environ["PYTEST_DEBUG_TEMPROOT"] = _temproot

import pytest

import bsod
import codehealth
import diagnose
import disk
import events
import homenet
import kernel_cpu
import maintenance
import network
import nlq
import processes
import windesktopmgr as wdm

# ── Production-file isolation (autouse, session-scoped) ───────────────────────
#
# RCA for the 2026-05-08 "MoCA names disappeared" incident pinned the wipe to
# the 10:55 window when pytest ran pre-commit hooks for commit e640534. The
# inventory dropped from ~32 KB to ~9 KB in a single scan/light cycle while
# the live tray was running. The suspect path: a test in the suite imported
# homenet, exercised a route that called _save_homenet_inventory without
# mocking the save path, and the call wrote into the REAL inventory file
# (C:\shigsapps\windesktopmgr\homenet_inventory.json -- the same one the
# tray was reading) because nothing redirected HOMENET_INVENTORY_FILE.
#
# This session-scoped autouse fixture closes that gap structurally: every
# test in the suite gets a fresh tmp_path-backed homenet_inventory.json by
# default. Tests that need to test the inventory load/save itself
# (TestInventoryLoadFailSafeAgainstStateWipe etc.) override locally via
# monkeypatch -- their override wins because they run AFTER this fixture.
#
# Without this fixture, any future test that accidentally hits an unmocked
# _save_homenet_inventory would clobber the user's production state again.


@pytest.fixture(autouse=True, scope="session")
def _isolate_homenet_inventory_file(tmp_path_factory):
    """Redirect homenet.HOMENET_INVENTORY_FILE to a per-session tmp path
    so no test can write to the user's real inventory file.

    Returns the test path so tests that want to read what was written
    can resolve it without hardcoding."""
    test_inv = tmp_path_factory.mktemp("homenet_inventory_isolated") / "homenet_inventory.json"
    real = homenet.HOMENET_INVENTORY_FILE
    homenet.HOMENET_INVENTORY_FILE = str(test_inv)
    try:
        yield str(test_inv)
    finally:
        homenet.HOMENET_INVENTORY_FILE = real


@pytest.fixture(autouse=True)
def _only_this_process(request, mocker):
    """Unit tests that reach the real psutil see this process alone. Walking
    every process took minutes per test on 2027-01-01, when Windows needed
    ~0.3s per lookup. Integration tests still see the whole machine."""
    if not request.node.get_closest_marker("integration"):
        mocker.patch("psutil.pids", return_value=[os.getpid()])


@pytest.fixture(autouse=True)
def _no_real_nas_probe(request, mocker):
    """Mapped-drive reachability is a real name lookup + TCP connect to the NAS
    (credentials._tcp_probe). Default every test to "NAS answers" so results
    never depend on the LAN; ``@pytest.mark.real_nas_probe`` keeps the real
    function for the tests that drive it with a mocked socket."""
    if not request.node.get_closest_marker("real_nas_probe"):
        mocker.patch("credentials._tcp_probe", return_value=True)


# Same structural guard for the Diagnose audit trail, which holds the exact
# payloads sent off-machine. A diagnosis worker thread writes history after
# its session turns terminal, so a test that forgets to redirect the file (or
# a worker that outlives a test's own monkeypatch) must land here, never in
# the live tray's diagnose_history.json. test_diagnose.py additionally gives
# each test its own file on top of this.


@pytest.fixture(autouse=True, scope="session")
def _isolate_diagnose_history_file(tmp_path_factory):
    """Redirect diagnose.DIAGNOSE_HISTORY_FILE to a per-session tmp path."""
    test_file = tmp_path_factory.mktemp("diagnose_history_isolated") / "diagnose_history.json"
    real = diagnose.DIAGNOSE_HISTORY_FILE
    diagnose.DIAGNOSE_HISTORY_FILE = str(test_file)
    try:
        yield str(test_file)
    finally:
        diagnose.DIAGNOSE_HISTORY_FILE = real


# Code health (backlog #52): the Dashboard now reads codehealth_state.json and
# scans append to codehealth_history.json, so every test gets tmp copies of the
# scan state, history and schedule files -- a real critical scan must not leak
# into dashboard tests, and no test may write the live tray's files.


@pytest.fixture(autouse=True, scope="session")
def _isolate_codehealth_files(tmp_path_factory):
    """Redirect codehealth's state / history / schedule / emitted files and the
    backlog inbox (plus post_update_check's inbox path) to a per-session tmp
    dir. The inbox lives in the repo root, so a test that triggers a scan or a
    post-update entry without its own patch must never write the deployed
    checkout's backlog_inbox.md (2026-11-22)."""
    import post_update_check

    d = tmp_path_factory.mktemp("codehealth_isolated")
    names = {
        "STATE_FILE": "state.json",
        "HISTORY_FILE": "history.json",
        "SCHEDULE_FILE": "schedule.json",
        "EMITTED_FILE": "emitted.json",
        "BACKLOG_INBOX_PATH": "backlog_inbox.md",
    }
    real = {attr: getattr(codehealth, attr) for attr in names}
    for attr, fname in names.items():
        setattr(codehealth, attr, str(d / fname))
    real_puc_inbox = post_update_check.BACKLOG_FILE
    post_update_check.BACKLOG_FILE = d / "backlog_inbox.md"
    try:
        yield d
    finally:
        for attr, value in real.items():
            setattr(codehealth, attr, value)
        post_update_check.BACKLOG_FILE = real_puc_inbox


# ── Fixture loading helpers ───────────────────────────────────────────────────

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")


def frontend_js_files() -> list[str]:
    """Absolute paths of the frontend JS files, in the order index.html loads them.

    Backlog #72 split static/js/app.js into app.js + static/js/tabs/*.js;
    index.html's <script> tags are the one source of truth for the list.
    """
    with open(os.path.join(PROJECT_ROOT, "templates", "index.html"), encoding="utf-8") as f:
        srcs = re.findall(r'<script src="/(static/js/[^"]+)"', f.read())
    return [os.path.join(PROJECT_ROOT, *s.split("/")) for s in srcs]


def read_frontend_js() -> str:
    """All frontend JS as one string, for source-content assertions."""
    parts = []
    for path in frontend_js_files():
        with open(path, encoding="utf-8") as f:
            parts.append(f.read())
    return "\n".join(parts)


def load_fixture(relative_path: str):
    """Load a JSON fixture file and return the 'data' field.

    Args:
        relative_path: path relative to tests/fixtures/ (e.g. "powershell/ps_disk_health.json")

    Returns the 'data' field from the fixture, or the full contents if no 'data' key.
    Raises pytest.skip if the fixture file doesn't exist.
    """
    path = os.path.join(FIXTURES_DIR, relative_path)
    if not os.path.exists(path):
        pytest.skip(f"Fixture not found: {relative_path} — run capture_fixtures.py")
    with open(path, encoding="utf-8") as f:
        obj = json.load(f)
    return obj.get("data", obj)


@dataclass
class MockResult:
    """Simulate subprocess.CompletedProcess for snapshot/E2E tests."""

    stdout: str = ""
    returncode: int = 0
    stderr: str = ""


# ── App / client fixtures ──────────────────────────────────────────────────────


@pytest.fixture(scope="session")
def app():
    wdm.app.config["TESTING"] = True
    wdm.app.config["WTF_CSRF_ENABLED"] = False
    return wdm.app


@pytest.fixture
def client(app):
    with app.test_client() as c:
        yield c


# ── Global state reset (autouse — runs before every test) ─────────────────────


@pytest.fixture(autouse=True)
def reset_globals():
    """Reset every mutable module-level global before each test."""
    # Headless mode (set by tray.py — must be off during tests)
    wdm.HEADLESS_MODE = False

    # Driver scan state
    wdm._wu_driver_cache = None
    wdm._scan_results = None
    wdm._scan_status = {"status": "idle", "progress": 0, "message": "Ready to scan"}

    # Knowledge caches (normally loaded from JSON on startup)
    bsod._bsod_cache.clear()
    events._event_cache.clear()
    wdm._startup_cache.clear()
    processes._process_cache.clear()
    wdm._services_cache.clear()

    # In-flight sets / queues — drain without blocking
    bsod._bsod_in_flight.clear()
    events._lookup_in_flight.clear()
    wdm._startup_in_flight.clear()
    processes._process_in_flight.clear()
    wdm._services_in_flight.clear()

    # Disk analyzer caches (_winsxs_cache persists DISM results for 1h).
    # Lives in the `disk` blueprint module after the backlog-#22 extraction.
    disk._winsxs_cache["ts"] = 0.0
    disk._winsxs_cache["data"] = None
    # PCIe card topology (10 min TTL). Without this reset a warm cache from an
    # earlier test serves real hardware data straight past a test's mocks.
    disk._topology_cache["ts"] = 0.0
    disk._topology_cache["data"] = None

    # Throughput / CPU-percent delta accumulators. These persist a "previous
    # sample" keyed by adapter/PID across calls; a prior test's baseline would
    # make a later test's first get_network_metrics()/get_process_list() report
    # a nonzero delta (order-dependent failures). Clear under their locks.
    with processes._cpu_samples_lock:
        processes._last_cpu_samples.clear()
    with network._net_samples_lock:
        network._last_net_samples.clear()

    # Dashboard summary cache (serves last-known-good for 30 s). Stale
    # cache between tests would cause later tests to "see" an earlier
    # test's mocked collectors and silently skip their own mocks.
    wdm._dashboard_cache_clear()

    # NVIDIA update info cache (10-min TTL). Must reset between tests so
    # a prior test's cached result doesn't bleed into the next test.
    wdm._reset_nvidia_update_cache()

    # Baseline WMI service-enrichment cache (45 s TTL). Reset so a prior
    # test's cached/stale enrichment doesn't leak into the next test.
    import baseline

    baseline._reset_wmi_enrich_cache()

    # Request-log flood suppressor state -- a prior test's requests must
    # not cause a later test's first request to be silently suppressed
    # as a duplicate.
    wdm._request_log_suppressor._state.clear()

    # Inventory load-failure flag (homenet.py, added 2026-05-12 to fix the
    # silent state-wipe regression). Must reset between tests so a prior
    # test that deliberately triggered a load failure doesn't make later
    # tests' _save_homenet_inventory calls a no-op.
    import homenet

    homenet._inventory_load_failed = False
    homenet._inventory_load_failure_reason = ""

    # Diagnose engine (diagnose.py): session registry, per-process model-call
    # cap and the lazily built SDK client. A prior test's sessions would count
    # toward _MAX_ACTIVE ("busy"), and a spent call counter would make a later
    # test see "call_cap" instead of its own mocks.
    with diagnose._sessions_lock:
        diagnose._sessions.clear()
    diagnose._model_calls = 0
    diagnose._client = None
    # NLQ's shared Anthropic client: a cached mock would leak past later tests' patches.
    nlq._client = None

    # Cleanup-tab scan registry (maintenance.py). A test that mocks
    # threading.Thread and starts a scan leaves its slot at running=True
    # forever (the worker never runs to clear it); under xdist the next test
    # on that worker then sees a "running" junk scan (flaky 2026-10-09).
    # Reset the junk slot IN PLACE -- the legacy _scan_state alias must stay
    # bound to it -- and drop every other key.
    with maintenance._scans_lock:
        junk = maintenance._scans["junk"]
        junk.update({"running": False, "result": None, "ts": 0.0})
        maintenance._scans.clear()
        maintenance._scans["junk"] = junk

    # Kernel-thread sampler (kernel_cpu.py, #75): the previous snapshot +
    # stuck streaks persist across calls; a prior test's baseline would make
    # a later get_thermals() report a delta or a stuck thread.
    kernel_cpu._reset()
    # LHM last-good data.json (30 s stall grace): a prior test's tree must
    # not answer for a later test whose mocked request fails.
    import lhm

    lhm._reset_data_cache()

    yield  # run the test

    # Post-test cleanup (same as pre-test for symmetry)
    bsod._bsod_cache.clear()
    events._event_cache.clear()
    wdm._startup_cache.clear()
    processes._process_cache.clear()
    wdm._services_cache.clear()


@pytest.fixture(autouse=True)
def _no_real_kernel_snapshot(monkeypatch):
    """Never read the real System process threads (ntdll) in unit tests --
    get_thermals() samples on every call. test_kernel_cpu.py keeps its own
    reference to the real function for the parsing tests."""
    monkeypatch.setattr(kernel_cpu, "snapshot_system_threads", lambda: None)


# ── Reusable data fixtures ─────────────────────────────────────────────────────


@pytest.fixture
def sample_crashes():
    return [
        {
            "timestamp": "2026-03-01T10:00:00+00:00",
            "error_code": "HYPERVISOR_ERROR",
            "stop_code": "0x00020001",
            "faulty_driver": "intelppm.sys",
            "source": "event_log",
            "event_id": 1001,
        },
        {
            "timestamp": "2026-03-05T14:30:00+00:00",
            "error_code": "KERNEL_SECURITY_CHECK_FAILURE",
            "stop_code": "0x00000139",
            "faulty_driver": "ntoskrnl.exe",
            "source": "event_log",
            "event_id": 1001,
        },
    ]


@pytest.fixture
def mock_subprocess_ok(mocker):
    """Mock subprocess.run to return an empty JSON array."""
    mock = mocker.patch("windesktopmgr.subprocess.run")
    mock.return_value.stdout = "[]"
    mock.return_value.returncode = 0
    mock.return_value.stderr = ""
    return mock
