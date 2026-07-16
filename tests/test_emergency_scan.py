"""Regression tests for the emergency-stop pass (#1872).

The golden fixtures for ``find_emergency_issues`` live in
``test_emergency_detectors.py``; this file covers the #1872 fixes:

* the pass used to scan raw source, so a ``_pause()`` call parked in a comment
  false-positived ``pause-without-unpause`` and an ``unpause`` / ``authorized``
  word in a comment false-negatived a real one-way / unprotected pause;
* ``_PAUSE_NAME_RE`` only matched the bare verbs, so common entry points
  (``setPaused``, ``stop``, ``emergencyShutdown``, ``pauseContract``) never
  reached the ``unprotected-pause`` check;
* ``_AUTH_GUARD_RE`` credited the standalone word ``authorized`` and any
  ``require(... msg.sender ...)`` (a balance check) as authorization.

``strip_noncode`` now blanks comments/strings first (preserving byte offsets),
the name set is broadened but still anchored, and the guard set only credits a
real caller check (#1023).
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.emergency_scan import (
    find_emergency_issues,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_emergency_issues([("C.sol", src)])}


class TestCommentStripping:
    def test_commented_pause_call_no_false_positive(self):
        # #1872 FP: a `_pause()` mentioned only in a comment must not fire
        # pause-without-unpause.
        src = """
        contract C {
            // to pause we would call _pause() but there is no such path
            function ok() external pure {}
        }
        """
        assert _shapes(src) == set()

    def test_block_commented_pause_call_no_false_positive(self):
        src = """
        contract C {
            /* pausing note: _pause() would freeze the flow */
            function ok() external pure {}
        }
        """
        assert _shapes(src) == set()

    def test_commented_unpause_word_no_longer_suppresses(self):
        # #1872 FN: a real one-way pause whose comment mentions `unpause` must
        # still fire pause-without-unpause.
        src = """
        contract C {
            // there is no unpause path on purpose
            function pause() external onlyOwner {
                _pause();
            }
        }
        """
        assert "pause-without-unpause" in _shapes(src)

    def test_commented_authorized_word_no_longer_suppresses(self):
        # #1872 FN: an `authorized` guard word living only in the body comment
        # must not credit the pause as protected.
        src = """
        contract C {
            function pause() external {
                // caller must be authorized (enforced off-chain)
                _pause();
            }
            function unpause() external onlyOwner {
                _unpause();
            }
        }
        """
        assert "unprotected-pause" in _shapes(src)


class TestBroadenedPauseNames:
    def test_set_paused_reaches_check(self):
        src = """
        contract C {
            bool paused;
            function setPaused() external {
                paused = true;
            }
        }
        """
        assert "unprotected-pause" in _shapes(src)

    def test_stop_reaches_check(self):
        src = """
        contract C {
            function stop() external {
                _pause();
            }
            function unpause() external onlyOwner { _unpause(); }
        }
        """
        assert "unprotected-pause" in _shapes(src)

    def test_emergency_shutdown_reaches_check(self):
        src = """
        contract C {
            function emergencyShutdown() external {
                _pause();
            }
            function unpause() external onlyOwner { _unpause(); }
        }
        """
        assert "unprotected-pause" in _shapes(src)

    def test_pause_contract_reaches_check(self):
        src = """
        contract C {
            function pauseContract() external {
                _pause();
            }
            function unpause() external onlyOwner { _unpause(); }
        }
        """
        assert "unprotected-pause" in _shapes(src)

    def test_unrelated_stop_name_not_swept_in(self):
        # `stopLoss` is not a pause entry; the anchored branch must not match it
        # even though its body would satisfy the effect gate.
        src = """
        contract C {
            bool paused;
            function stopLoss() external {
                paused = true;
            }
        }
        """
        assert "unprotected-pause" not in _shapes(src)

    def test_unrelated_emergency_name_not_swept_in(self):
        # `emergencyWithdraw` is not a pause entry — broadening emergency* must
        # stay scoped to the stop/pause/shutdown/halt/freeze suffixes.
        src = """
        contract C {
            bool paused;
            function emergencyWithdraw() external {
                paused = true;
            }
        }
        """
        assert "unprotected-pause" not in _shapes(src)


class TestAuthGuardRefinement:
    def test_standalone_authorized_word_not_credited(self):
        # #1023: a bare `authorized` flag read is not a caller check.
        src = """
        contract C {
            bool authorized;
            function pause() external {
                require(authorized);
                _pause();
            }
            function unpause() external onlyOwner { _unpause(); }
        }
        """
        assert "unprotected-pause" in _shapes(src)

    def test_balance_check_require_not_credited(self):
        # #1023: a require that merely reads msg.sender (a balance check) is not
        # authorization.
        src = """
        contract C {
            mapping(address => uint) balances;
            function pause() external {
                require(balances[msg.sender] >= 1);
                _pause();
            }
            function unpause() external onlyOwner { _unpause(); }
        }
        """
        assert "unprotected-pause" in _shapes(src)

    def test_msg_sender_equality_still_credited(self):
        # A genuine `msg.sender == owner` guard must keep the pause quiet.
        src = """
        contract C {
            address owner;
            function pause() external {
                require(msg.sender == owner);
                _pause();
            }
            function unpause() external onlyOwner { _unpause(); }
        }
        """
        assert "unprotected-pause" not in _shapes(src)

    def test_reversed_msg_sender_equality_in_require_still_credited(self):
        # #1502: the `owner == msg.sender` ordering, enforced in a require, is a
        # real caller check and must keep the pause quiet.
        src = """
        contract C {
            address owner;
            function pause() external {
                require(owner == msg.sender);
                _pause();
            }
            function unpause() external onlyOwner { _unpause(); }
        }
        """
        assert "unprotected-pause" not in _shapes(src)

    def test_nonenforcing_msg_sender_equality_not_credited(self):
        # #1502: a `msg.sender == owner` equality assigned to a bool and never
        # enforced is NOT authorization -- `_pause()` runs unconditionally, so
        # anyone can halt the protocol. The equality must be enforced inside a
        # require() (or an if-revert `!=` shape) to count.
        src = """
        contract C {
            address owner;
            function pause() external {
                bool isOwner = msg.sender == owner;
                if (isOwner) {}
                _pause();
            }
            function unpause() external onlyOwner { _unpause(); }
        }
        """
        assert "unprotected-pause" in _shapes(src)

    def test_msg_sender_equality_outside_require_not_credited(self):
        # #1502: the equality living in a separate statement from the require
        # (the require guards something unrelated) must not be credited across
        # the `;` boundary.
        src = """
        contract C {
            address owner;
            function pause() external {
                require(block.timestamp > 0);
                bool isOwner = msg.sender == owner;
                _pause();
            }
            function unpause() external onlyOwner { _unpause(); }
        }
        """
        assert "unprotected-pause" in _shapes(src)

    def test_role_check_still_credited(self):
        src = """
        contract C {
            function pause() external {
                require(hasRole(PAUSER_ROLE, msg.sender));
                _pause();
            }
            function unpause() external onlyOwner { _unpause(); }
        }
        """
        assert "unprotected-pause" not in _shapes(src)

    def test_only_modifier_still_credited(self):
        src = """
        contract C {
            function pause() external onlyGuardian {
                _pause();
            }
            function unpause() external onlyGuardian { _unpause(); }
        }
        """
        assert "unprotected-pause" not in _shapes(src)


class TestOffsetPreservation:
    def test_line_number_unchanged_by_stripping(self):
        # strip_noncode blanks spans to same-length spaces and keeps newlines, so
        # the commented `_pause()` on line 3 is skipped and the live one on line 6
        # is reported at its true line.
        src = (
            "contract C {\n"                      # 1
            "    /* pausing note:\n"              # 2
            "       we call _pause() below\n"     # 3  (commented _pause)
            "    */\n"                            # 4
            "    function pause() external {\n"   # 5
            "        _pause();\n"                 # 6  (live _pause)
            "    }\n"                             # 7
            "}\n"
        )
        issues = [i for i in find_emergency_issues([("C.sol", src)])
                  if i.shape == "pause-without-unpause"]
        assert len(issues) == 1
        assert issues[0].line == 6


class TestScanFindings:
    def test_scan_findings_ignores_commented_pause(self):
        src = """
        contract C {
            // _pause() only in a comment
            function ok() external pure {}
        }
        """
        assert scan_findings([("C.sol", src)]) == []
