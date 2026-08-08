"""The bytecode call-OUT surface. (#3633)

The dispatcher pass recovered the call-IN surface in real depth; for call-out
the whole capability was counting opcodes — a ">8 external calls" threshold, a
call-site delta, and `has_delegatecall` as a boolean. Nothing recovered who is
called, what is called on them, or whether the answer is checked, and there was
no PUSH20 extraction anywhere in the repo.

Fixtures are hand-assembled opcode strings rather than compiled contracts:
the unit under test is the stack walk, and a fixture that says exactly which
opcodes are present is the one that fails for the right reason.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
    outbound_calls,
    run_outbound_call_surface,
)

#: PUSH20 <0xaa…>; PUSH4 transfer; GAS; CALL; ISZERO
CONST_CALLEE = "73" + "aa" * 20 + "63a9059cbb" + "5a" + "f1" + "15"
#: PUSH1 0x00; CALLDATALOAD; DELEGATECALL; POP
CALLDATA_DELEGATE = "600035" + "f4" + "50"
#: PUSH1 0x02; SLOAD; PUSH4 balanceOf; GAS; STATICCALL; ISZERO
STORAGE_CALLEE = "600254" + "6370a08231" + "5a" + "fa" + "15"
#: PUSH20 <0xbb…>; GAS; CALL; POP  — result discarded
UNCHECKED = "73" + "bb" * 20 + "5a" + "f1" + "50"


def _one(hex_bc: str) -> dict:
    calls = outbound_calls(hex_bc)
    assert len(calls) == 1, calls
    return calls[0]


class TestCalleeProvenance:
    """The provenance ladder IS the trust model of the integration: a
    hardcoded router and a caller-supplied target are different protocols, and
    both used to read as "an external call"."""

    def test_a_push20_immediate_is_a_hardcoded_counterparty(self):
        c = _one(CONST_CALLEE)
        assert c["callee"]["mode"] == "const"
        assert c["callee"]["value"] == "0x" + "aa" * 20

    def test_an_sload_names_the_slot_it_came_from(self):
        c = _one(STORAGE_CALLEE)
        assert c["callee"] == {"mode": "storage", "value": "slot 0x2"}

    def test_a_calldata_operand_is_caller_supplied(self):
        assert _one(CALLDATA_DELEGATE)["callee"]["mode"] == "calldata"

    def test_address_this_is_its_own_mode(self):
        assert _one("30" + "5a" + "f1")["callee"]["mode"] == "self"

    def test_an_unresolvable_operand_is_unknown_never_a_guess(self):
        """A WRONG callee names a counterparty the contract never calls, which
        is worse than an absent one."""
        c = _one("01" + "f1")   # ADD then CALL: nothing to read
        assert c["callee"]["mode"] == "unknown"
        assert c["callee"]["value"] == ""


class TestOutboundSelector:
    def test_a_push4_selector_is_recovered(self):
        assert _one(CONST_CALLEE)["selector"] == "0xa9059cbb"

    def test_a_left_aligned_push32_selector_is_recovered(self):
        word = "a9059cbb" + "00" * 28
        assert _one("7f" + word + "5a" + "f1")["selector"] == "0xa9059cbb"

    def test_a_forwarded_call_has_no_static_selector(self):
        """A router forwarding caller-supplied calldata genuinely has none, and
        inventing one would misdescribe the integration."""
        assert _one(CALLDATA_DELEGATE)["selector"] == ""


class TestReturnValueHandling:
    """The ground truth `run_return_value_assumptions` needs: that pass is a
    source regex, so it cannot see through a router or multicall abstraction,
    and cannot see a callee whose source is not in scope at all."""

    def test_a_branch_on_the_flag_counts_as_checked(self):
        assert _one(CONST_CALLEE)["retChecked"] is True

    def test_a_popped_flag_is_unchecked(self):
        assert _one(UNCHECKED)["retChecked"] is False


class TestGasAndReturndata:
    def test_gas_forwards_when_the_gas_opcode_precedes_the_call(self):
        assert _one(CONST_CALLEE)["gasCapped"] is False

    def test_a_literal_stipend_is_a_cap(self):
        assert _one("73" + "aa" * 20 + "612710" + "f1")["gasCapped"] is True

    def test_returndatacopy_after_the_call_is_recorded(self):
        assert _one("73" + "aa" * 20 + "5a" + "f1" + "3e")["returndataCopied"]


class TestEveryCallOpcodeIsCovered:
    def test_all_four_kinds(self):
        kinds = [outbound_calls("73" + "aa" * 20 + "5a" + op)[0]["kind"]
                 for op in ("f1", "f2", "f4", "fa")]
        assert kinds == ["CALL", "CALLCODE", "DELEGATECALL", "STATICCALL"]

    def test_a_push_immediate_is_never_decoded_as_an_opcode(self):
        """`PUSH2 0xf1f1` contains the CALL byte twice in its DATA."""
        assert outbound_calls("61f1f1" + "00") == []


class TestMalformedInputDoesNotCrash:
    def test_bad_hex(self):
        assert outbound_calls("zzzz") == []

    def test_empty(self):
        assert outbound_calls("") == []

    def test_a_truncated_push_at_the_end(self):
        assert outbound_calls("7f" + "aa" * 4) == []


class TestTheRun:
    def _run(self, tmp_path, **targets):
        return run_outbound_call_surface(
            [{"label": k, "bytecode": v} for k, v in targets.items()],
            Path(tmp_path), output_dir=Path(tmp_path))

    def test_a_caller_supplied_callee_is_a_lead(self, tmp_path):
        run = self._run(tmp_path, Router=CALLDATA_DELEGATE)
        dets = {f.detector for f in run.findings}
        assert "outbound-callee-caller-supplied" in dets

    def test_a_calldata_delegatecall_is_high(self, tmp_path):
        run = self._run(tmp_path, Proxy=CALLDATA_DELEGATE)
        [f] = [x for x in run.findings
               if x.detector == "outbound-delegatecall-unresolved-callee"]
        assert f.severity == "High"
        assert "trusted computing base" in f.description

    def test_an_unchecked_return_is_reported(self, tmp_path):
        run = self._run(tmp_path, Vault=UNCHECKED)
        assert any(f.detector == "outbound-return-unchecked" for f in run.findings)

    def test_a_clean_hardcoded_integration_only_gets_the_inventory(self, tmp_path):
        run = self._run(tmp_path, Token=CONST_CALLEE)
        assert {f.detector for f in run.findings} == {"outbound-call-surface"}

    def test_the_inventory_names_the_provenance_mix(self, tmp_path):
        run = self._run(tmp_path, Token=CONST_CALLEE)
        [f] = run.findings
        assert "const=1" in f.description
        assert "1 with a statically-known selector" in f.description

    def test_no_bytecode_is_skipped_not_clean(self, tmp_path):
        """"nothing reached this pass" and "this contract calls nobody" are
        different claims."""
        run = self._run(tmp_path)
        assert run.status == "skipped"
        assert "UNKNOWN rather than empty" in run.error

    def test_the_raw_dump_is_written_per_target(self, tmp_path):
        self._run(tmp_path, Token=CONST_CALLEE)
        raw = Path(tmp_path) / "raw" / "outbound-calls-Token.txt"
        assert raw.exists()
        assert "0xa9059cbb" in raw.read_text()

    def test_a_target_with_no_call_sites_says_so_in_its_dump(self, tmp_path):
        self._run(tmp_path, Pure="6000")
        raw = Path(tmp_path) / "raw" / "outbound-calls-Pure.txt"
        assert "(no outbound call sites)" in raw.read_text()
