"""Architecture attribution for the external-tool pre-flight (#3328).

`scripts/install-audit-toolchains.sh` had no `uname` anywhere and hardcoded
`echidna-linux-x86_64.tar.gz`, so an aarch64 host produced a *quietly weaker
audit*: every wrapper no-ops with a `skippedReason` when its binary is absent,
so `scan_all` still returned, p5 still emitted results, and Echidna simply
never ran. These tests pin both halves of the fix — the script selects
arch-correct assets and records what it observed, and `audit-core tools` reads
that back so an architecture gap is not shown as a plain ✗.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.toolchain_arch import (
    STATUS_FAILED,
    STATUS_NO_BUILD_FOR_ARCH,
    InstallOutcome,
    current_platform,
    install_record_path,
    load_install_outcomes,
    normalise_machine,
    normalise_system,
    parse_install_record,
    platform_key,
)
from audit_core.tools_report import format_report, probe_tools, report_dict

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = _REPO_ROOT / "scripts" / "install-audit-toolchains.sh"


# ── pure core ───────────────────────────────────────────────────────────────


class TestPlatformKey:
    def test_the_two_spellings_of_arm_are_one_machine(self):
        # Darwin says arm64, most Linux distros say aarch64, and they are the
        # same silicon — keying them apart would split one platform's record
        # across two keys and neither would ever match.
        assert normalise_machine("arm64") == normalise_machine("aarch64") == "aarch64"

    def test_the_two_spellings_of_intel_are_one_machine(self):
        assert normalise_machine("amd64") == normalise_machine("x86_64") == "x86_64"

    def test_unknown_hardware_passes_through_rather_than_being_guessed(self):
        assert normalise_machine("riscv64") == "riscv64"
        assert normalise_machine("") == "unknown"

    def test_system_is_lowercased(self):
        assert normalise_system("Linux") == "linux"
        assert normalise_system("Darwin") == "darwin"

    def test_key_is_os_and_machine(self):
        # A darwin-arm64 release says nothing about linux-aarch64, so the key
        # has to carry both halves.
        assert platform_key("Linux", "aarch64") == "linux-aarch64"
        assert platform_key("Darwin", "arm64") == "darwin-aarch64"
        assert platform_key("Linux", "x86_64") == "linux-x86_64"

    def test_current_platform_is_well_formed(self):
        assert "-" in current_platform()


class TestParseInstallRecord:
    def _record(self, **over):
        row = {"binary": "echidna", "status": STATUS_NO_BUILD_FOR_ARCH,
               "reason": "no linux-aarch64 release asset published",
               "platform": "linux-aarch64"}
        row.update(over)
        return {"platform": "linux-aarch64", "tools": [row]}

    def test_reads_a_row(self):
        out = parse_install_record(self._record(), platform="linux-aarch64")
        assert out["echidna"].status == STATUS_NO_BUILD_FOR_ARCH
        assert out["echidna"].arch_attributable

    def test_a_record_from_another_platform_is_dropped(self):
        # The load-bearing guard: a record left behind by an x86_64 run must
        # never label an aarch64 host's gaps. Believing it would manufacture
        # exactly the wrong reason, which is worse than the bare ✗ this
        # replaces.
        out = parse_install_record(self._record(), platform="linux-x86_64")
        assert out == {}

    def test_a_failed_install_is_not_arch_attributable(self):
        # "install failed" is fixable by re-running the installer;
        # "no build for this arch" is not. Only the second suppresses the hint.
        out = parse_install_record(
            self._record(status=STATUS_FAILED, reason="network policy"),
            platform="linux-aarch64")
        assert not out["echidna"].arch_attributable

    def test_a_bare_list_is_accepted(self):
        rows = self._record()["tools"]
        assert parse_install_record(rows, platform="linux-aarch64")

    @pytest.mark.parametrize("raw", [
        None, "", 3, [], {}, {"tools": "nope"}, {"tools": [None, 7, "x"]},
        {"tools": [{"binary": "", "status": "failed", "platform": "linux-aarch64"}]},
        {"tools": [{"binary": "x", "status": "", "platform": "linux-aarch64"}]},
        {"tools": [{"binary": "x", "status": "failed"}]},  # no platform
    ])
    def test_malformed_input_degrades_to_no_attribution(self, raw):
        # This feeds the Phase-0 pre-flight. A truncated or hand-edited cache
        # file must cost a reason string, never the ✓/✗ table.
        assert parse_install_record(raw, platform="linux-aarch64") == {}

    def test_a_non_string_reason_degrades_to_empty(self):
        out = parse_install_record(
            self._record(reason=42), platform="linux-aarch64")
        assert out["echidna"].reason == ""


class TestLoadInstallOutcomes:
    def test_absent_record_is_the_normal_case(self, tmp_path):
        assert load_install_outcomes(tmp_path / "nope.json") == {}

    def test_corrupt_record_never_raises(self, tmp_path):
        p = tmp_path / "toolchain-install.json"
        p.write_text("{not json", encoding="utf-8")
        assert load_install_outcomes(p) == {}

    def test_round_trip(self, tmp_path):
        p = tmp_path / "toolchain-install.json"
        p.write_text(json.dumps({"tools": [{
            "binary": "echidna", "status": STATUS_NO_BUILD_FOR_ARCH,
            "reason": "no linux-aarch64 release asset published",
            "platform": "linux-aarch64"}]}), encoding="utf-8")
        out = load_install_outcomes(p, platform="linux-aarch64")
        assert out["echidna"].reason.startswith("no linux-aarch64")

    def test_env_override_wins_over_xdg_state(self, tmp_path):
        with patch.dict(os.environ, {"AUDIT_CORE_TOOLCHAIN_REPORT": str(tmp_path / "r.json")}):
            assert install_record_path() == tmp_path / "r.json"

    def test_xdg_state_home_is_honoured(self, tmp_path):
        env = {"XDG_STATE_HOME": str(tmp_path)}
        with patch.dict(os.environ, env):
            os.environ.pop("AUDIT_CORE_TOOLCHAIN_REPORT", None)
            assert install_record_path() == tmp_path / "audit-core" / "toolchain-install.json"


# ── the ✓/✗ table ───────────────────────────────────────────────────────────


def _outcome(status: str, reason: str) -> dict[str, InstallOutcome]:
    return {"echidna": InstallOutcome(
        binary="echidna", status=status, reason=reason, platform="linux-aarch64")}


class TestToolsReportAttribution:
    def test_arch_gap_is_distinguished_from_plain_absence(self):
        reason = "no linux-aarch64 release asset published; probed <urls>"
        with patch("audit_core.tools_report.which", return_value=False), \
             patch("audit_core.toolchain_arch.load_install_outcomes",
                   return_value=_outcome(STATUS_NO_BUILD_FOR_ARCH, reason)):
            rows = probe_tools()
        echidna = next(r for r in rows if r["binary"] == "echidna")
        slither = next(r for r in rows if r["binary"] == "slither")
        assert echidna["archUnavailable"] is True
        assert echidna["unavailableReason"] == reason
        # Everything the installer did not touch stays a plain ✗ — the honest
        # answer, rather than an invented reason.
        assert "unavailableReason" not in slither

    def test_a_failed_install_is_reported_but_not_as_an_arch_gap(self):
        with patch("audit_core.tools_report.which", return_value=False), \
             patch("audit_core.toolchain_arch.load_install_outcomes",
                   return_value=_outcome(STATUS_FAILED, "github unreachable")):
            rows = probe_tools()
        echidna = next(r for r in rows if r["binary"] == "echidna")
        assert echidna["archUnavailable"] is False
        assert echidna["unavailableReason"] == "github unreachable"

    def test_an_installed_tool_carries_no_excuse(self):
        # A stale "failed" record beside a working binary would read as a
        # problem that no longer exists.
        with patch("audit_core.tools_report.which", return_value=True), \
             patch("audit_core.tools_report._importable", return_value=True), \
             patch("audit_core.toolchain_arch.load_install_outcomes",
                   return_value=_outcome(STATUS_FAILED, "github unreachable")):
            rows = probe_tools()
        assert all("unavailableReason" not in r for r in rows)

    def test_report_dict_names_the_platform_and_the_arch_gaps(self):
        with patch("audit_core.tools_report.which", return_value=False), \
             patch("audit_core.toolchain_arch.load_install_outcomes",
                   return_value=_outcome(STATUS_NO_BUILD_FOR_ARCH, "no build")):
            d = report_dict()
        assert d["platform"] == current_platform()
        assert d["archUnavailable"] == ["echidna"]

    def test_format_report_suppresses_the_install_hint_for_an_arch_gap(self):
        # Telling an aarch64 reader to re-run an installer that has no asset to
        # fetch is the bare ✗ all over again.
        with patch("audit_core.tools_report.which", return_value=False), \
             patch("audit_core.toolchain_arch.load_install_outcomes",
                   return_value=_outcome(
                       STATUS_NO_BUILD_FOR_ARCH,
                       "no linux-aarch64 release asset published")):
            text = format_report()
        assert "unavailable: no linux-aarch64 release asset published" in text
        assert "No build for " in text
        block = text[text.index("✗ Echidna"):]
        block = block[:block.index("\n  ")] if "\n  " in block else block
        assert "install:" not in block

    def test_a_plain_gap_still_shows_its_install_hint(self):
        with patch("audit_core.tools_report.which", return_value=False), \
             patch("audit_core.toolchain_arch.load_install_outcomes", return_value={}):
            text = format_report()
        assert "install: pipx install mythril" in text
        assert "No build for " not in text


# ── the installer script ────────────────────────────────────────────────────


def _stub(directory: Path, name: str, body: str) -> None:
    p = directory / name
    p.write_text(body, encoding="utf-8")
    p.chmod(p.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)


#: The only directories the sandbox PATH inherits: coreutils and nothing else.
#: Every place the audit toolchain actually installs to — /usr/local/bin,
#: ~/.cargo/bin, ~/.local/bin, /opt/homebrew/bin — is deliberately excluded.
_SYSTEM_BIN_DIRS = ("/usr/bin", "/bin")

#: Tools whose *absence* is the precondition for the install path under test.
#: If a host ships one of these in a system bin dir the sandbox cannot exclude,
#: the test skips with that reason rather than reporting a false red.
_MUST_BE_ABSENT = ("echidna", "aderyn", "slither")


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
class TestInstallerScript:
    def test_no_unconditional_x86_asset_url_survives(self):
        # The whole defect in one line: a hardcoded
        # `echidna-linux-x86_64.tar.gz`. Any asset URL must interpolate the
        # detected arch, never name one.
        text = _SCRIPT.read_text(encoding="utf-8")
        for line in text.splitlines():
            if "releases" in line and "download" in line and "http" in line:
                assert "${ARCH}" in line or "$ARCH" in line, (
                    f"release asset URL does not name the detected arch: {line}")

    def test_the_script_detects_the_machine(self):
        text = _SCRIPT.read_text(encoding="utf-8")
        assert "uname -m" in text
        assert "uname -s" in text

    def _run(
        self, tmp_path: Path, machine: str, *,
        curl: str = "#!/bin/sh\nexit 22\n",
        tar_ok: bool = False,
    ) -> dict:
        """Run the real script with every network/install binary stubbed.

        The default *curl* exits 22, which is "the server answered with an HTTP
        error": github is reachable and no candidate asset exists. That is
        precisely the observation the no-build-for-arch verdict is allowed to
        rest on, and it is the only exit code that may produce it.

        PATH is *replaced*, not prepended to. The script is idempotent — line
        1 of every installer is `if have "$bin"; then record "$bin" present`
        — so on a machine that actually has the audit toolchain installed
        (i.e. any machine an audit runs on), inheriting the caller's PATH made
        echidna/aderyn/slither resolve to the real binaries, the install path
        under test never executed, and all six of these tests failed with
        `'present' != 'failed'`. The stub dir plus the two system directories
        holding coreutils is everything the script needs and nothing it could
        mistake for a pre-installed tool. (#3328 fixture, non-hermetic PATH)
        """
        stubs = tmp_path / "stub"
        stubs.mkdir()
        _stub(stubs, "uname",
              f'#!/bin/sh\ncase "$1" in\n -s) echo Linux ;;\n'
              f' -m) echo {machine} ;;\n *) echo Linux ;;\nesac\n')
        _stub(stubs, "curl", curl)
        for name in ("python", "pipx", "npm", "go", "cargo", "git",
                     "python3", "snarkjs"):
            _stub(stubs, name, "#!/bin/sh\nexit 1\n")
        _stub(stubs, "tar", "#!/bin/sh\nexit 0\n" if tar_ok else "#!/bin/sh\nexit 1\n")
        record = tmp_path / "toolchain-install.json"
        path = os.pathsep.join([str(stubs), *_SYSTEM_BIN_DIRS])
        for probed in _MUST_BE_ABSENT:
            if shutil.which(probed, path=path) is not None:
                pytest.skip(
                    f"{probed} resolves inside the sandbox PATH ({path}), so the "
                    "script's idempotent 'already on PATH' branch short-circuits "
                    "the install path these tests exercise")
        env = dict(os.environ)
        env["PATH"] = path
        env["AUDIT_CORE_TOOLCHAIN_REPORT"] = str(record)
        env["HOME"] = str(tmp_path / "home")
        (tmp_path / "home").mkdir()
        proc = subprocess.run(
            ["bash", str(_SCRIPT), "--analysis"],
            env=env, capture_output=True, text=True, timeout=600)
        assert proc.returncode == 0, proc.stderr[-2000:]
        assert record.is_file(), proc.stdout[-2000:]
        return json.loads(record.read_text(encoding="utf-8"))

    def test_runs_to_completion_on_aarch64_and_records_the_arch_gap(self, tmp_path):
        # The acceptance criterion, end to end: on aarch64 the script finishes,
        # every echidna candidate it probed named aarch64, and the 404s are
        # recorded as "no build for this platform" rather than as a bare
        # failure the pre-flight would send you round the install loop for.
        data = self._run(tmp_path, "aarch64")
        assert data["platform"] == "linux-aarch64"
        rows = {r["binary"]: r for r in data["tools"]}
        assert rows["echidna"]["status"] == STATUS_NO_BUILD_FOR_ARCH
        assert "linux-aarch64" in rows["echidna"]["reason"]
        assert "x86_64" not in rows["echidna"]["reason"], (
            "an aarch64 host must never have probed an x86_64 asset")

    def test_x86_64_still_probes_x86_64_assets(self, tmp_path):
        data = self._run(tmp_path, "x86_64")
        assert data["platform"] == "linux-x86_64"
        rows = {r["binary"]: r for r in data["tools"]}
        assert "x86_64" in rows["echidna"]["reason"]
        assert "aarch64" not in rows["echidna"]["reason"]

    def test_a_skipped_install_is_distinguishable_from_a_failed_one(self, tmp_path):
        # "On a failed or skipped install, make the reason distinguishable from
        # 'not requested'." A tool with no record at all is "not requested".
        data = self._run(tmp_path, "aarch64")
        rows = {r["binary"]: r for r in data["tools"]}
        assert rows["aderyn"]["status"] == "skipped"   # cargo stub fails
        assert rows["slither"]["status"] == STATUS_FAILED   # pip stub fails
        assert all(r["reason"] for r in data["tools"] if r["status"] != "present")
        assert "codeql" not in rows  # never attempted -> no record, plain ✗

    #: A curl that answers the `-I` tag probe with a real release URL and then
    #: "downloads" every asset. Exercises the arch-specific versioned candidate.
    _CURL_OK = (
        "#!/bin/sh\n"
        'case "$*" in\n'
        '  *-I*) printf "https://github.com/crytic/echidna/releases/tag/v2.3.3" ;;\n'
        "esac\n"
        "exit 0\n"
    )

    def test_a_downloadable_asset_installs_on_aarch64(self, tmp_path):
        # "The script runs to completion on aarch64 and installs everything that
        # has an ARM build." An aarch64 asset that exists is fetched and
        # unpacked, not skipped for being ARM.
        data = self._run(tmp_path, "aarch64", curl=self._CURL_OK, tar_ok=True)
        rows = {r["binary"]: r for r in data["tools"]}
        assert rows["echidna"]["status"] == "installed"

    def test_an_unpack_failure_is_not_reported_as_unreachable(self, tmp_path):
        # The download succeeded; only the unpack failed. This used to report
        # "release unreachable (github releases blocked?)", blaming the network
        # for a directory it could not write to, which sends the reader off
        # debugging the wrong thing entirely.
        data = self._run(tmp_path, "aarch64", curl=self._CURL_OK, tar_ok=False)
        rows = {r["binary"]: r for r in data["tools"]}
        assert rows["echidna"]["status"] == STATUS_FAILED
        assert "unreachable" not in rows["echidna"]["reason"]
        assert "writable bin dir" in rows["echidna"]["reason"]

    def test_a_transport_failure_is_never_an_arch_verdict(self, tmp_path):
        # curl exit 6 is "could not resolve host": github never answered, so
        # nothing was observed about which assets exist. Calling that "no build
        # for this arch" would invent a fact from a network outage.
        data = self._run(tmp_path, "aarch64", curl="#!/bin/sh\nexit 6\n")
        rows = {r["binary"]: r for r in data["tools"]}
        assert rows["echidna"]["status"] == STATUS_FAILED
        assert rows["echidna"]["status"] != STATUS_NO_BUILD_FOR_ARCH
