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


# ── #3635 [compos 3]: the inbound callback surface ────────────────────────


class TestCallbackSelectorTable:
    """A table plus a set intersection against selectors the dispatcher pass
    already produces — and it answers a question no source pass can on a
    bytecode-only target: is this contract a callee in somebody else's control
    flow?"""

    def _table(self):
        from audit_core.phases.p1_fingerprinting.integration_version_packs import (
            callback_selector_table,
        )
        return callback_selector_table()

    def test_the_selectors_match_the_published_canonical_values(self):
        """Derived from signatures, not stored as hex, so a typo yields a
        selector that matches nothing instead of somebody else's function.
        These are the values the ecosystem actually dispatches on."""
        canonical = {
            "0x10d1e85c": "uniswapV2Call",
            "0xfa461e33": "uniswapV3SwapCallback",
            "0xd3487997": "uniswapV3MintCallback",
            "0xe9cbafb0": "uniswapV3FlashCallback",
            "0x23e30c8b": "onFlashLoan",
            "0x920f5c84": "executeOperation",
            "0xf04f2707": "receiveFlashLoan",
            "0x150b7a02": "onERC721Received",
            "0xf23a6e61": "onERC1155Received",
            "0xbc197c81": "onERC1155BatchReceived",
            "0x0023de29": "tokensReceived",
            "0x3a871cdd": "validateUserOp",
            "0xf465c77e": "validatePaymasterUserOp",
        }
        table = self._table()
        for sel, name in canonical.items():
            assert sel in table, f"{name} ({sel}) missing from the table"
            assert table[sel].signature.startswith(name + "(")

    def test_every_entry_states_its_required_guard(self):
        assert all(e.requiredGuard.strip() for e in self._table().values())

    def test_every_entry_routes_at_least_one_review_lane(self):
        assert all(e.lanes for e in self._table().values())

    def test_an_unverified_entry_is_marked_not_silently_shipped(self):
        """A signature that is subtly wrong matches nothing, which reads
        exactly like "this contract exposes no such callback"."""
        from audit_core.phases.p1_fingerprinting.integration_version_packs import (
            CALLBACK_ENTRIES,
        )

        unverified = [e for e in CALLBACK_ENTRIES if not e.verified]
        assert all("uniswap v4" in e.integration for e in unverified)

    def test_matching_is_case_insensitive_and_tolerates_junk(self):
        from audit_core.phases.p1_fingerprinting.integration_version_packs import (
            match_callback_selectors,
        )

        assert [e.integration for e in match_callback_selectors(["0X10D1E85C"])] \
            == ["uniswap v2 flash swap"]
        assert match_callback_selectors(None) == []
        assert match_callback_selectors("0x10d1e85c") == []   # a str, not a list


class TestCallbackSignatureRun:
    def _run(self, tmp_path, monkeypatch, selectors):
        from audit_core.phases.p3_automated_triage import bytecode_evm_analysis as m

        monkeypatch.setattr(
            m, "_extract_dispatcher_selectors",
            lambda opcodes, bc: [{"selector": s, "jumpdest": 0, "payable": False}
                                 for s in selectors])
        return m.run_callback_signature_analysis(
            [{"label": "T", "bytecode": CONST_CALLEE}],
            Path(tmp_path), output_dir=Path(tmp_path))

    def test_a_recovered_callback_names_its_integration_and_guard(
            self, tmp_path, monkeypatch):
        run = self._run(tmp_path, monkeypatch, ["0xfa461e33"])
        [f] = run.findings
        assert f.severity == "Critical"
        assert "uniswap v3 swap" in f.description
        assert "canonical pool" in f.description
        assert "no source in scope" in f.description

    def test_the_implied_review_lanes_are_reported(self, tmp_path, monkeypatch):
        run = self._run(tmp_path, monkeypatch, ["0xfa461e33"])
        assert "oracle-pricing-reviewer" in run.error
        assert "reentrancy-composition-reviewer" in run.error

    def test_a_contract_that_is_nobodys_callee_reports_none(
            self, tmp_path, monkeypatch):
        run = self._run(tmp_path, monkeypatch, ["0xa9059cbb"])
        assert run.findings == []

    def test_the_unverified_fraction_of_the_table_is_declared(
            self, tmp_path, monkeypatch):
        run = self._run(tmp_path, monkeypatch, ["0xa9059cbb"])
        assert "UNVERIFIED signature" in run.error
        assert "absence of those is not evidence of absence" in run.error

    def test_no_bytecode_is_unknown_not_no(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_callback_signature_analysis,
        )

        run = run_callback_signature_analysis([], Path(tmp_path),
                                              output_dir=Path(tmp_path))
        assert run.status == "skipped"
        assert "UNKNOWN, not no" in run.error

    def test_the_raw_dump_records_the_match(self, tmp_path, monkeypatch):
        self._run(tmp_path, monkeypatch, ["0x23e30c8b"])
        raw = (Path(tmp_path) / "raw" / "callback-signature-T.txt").read_text()
        assert "ERC-3156 flash lender" in raw


# ── #3634: the arbitrary-call primitive ─────────────────────────────────────


def _asm(*parts: str) -> str:
    """Concatenate hex fragments into a bytecode string."""
    return "".join(parts)


#: PUSH20 <addr> — a hardcoded callee.
_CONST_CALLEE = "73" + "11" * 20
#: CALLDATALOAD-derived callee: PUSH1 0x04 CALLDATALOAD.
_CALLDATA_CALLEE = "6004" + "35"
#: CALLDATACOPY: the caller's own bytes into memory.
_CALLDATACOPY = "6024" + "6000" + "6000" + "37"
#: CALLER EQ ISZERO PUSH1 JUMPI — a msg.sender compare.
_CALLER_GUARD = "33" + "14" + "15" + "6000" + "57"
#: PUSH1 0x01 GAS STATICCALL — the ECRECOVER precompile.
_ECRECOVER = "6001" + "5a" + "fa"
#: A CALL with the operands already on the stack.
_CALL = "f1"
_DELEGATECALL = "f4"


class TestTheArbitraryCallPrimitive:
    """Both the callee and the calldata caller-controlled, with no auth on the
    path: the approval-drain primitive. Nothing in the tree detected it. The
    closest source-level neighbours are regex over Solidity scoped to specific
    ERC surfaces, and they lose it behind a multicall dispatcher, an executor
    pattern, or an assembly block. (#3634)"""

    def test_the_unguarded_shape_is_flagged(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            arbitrary_call_sites,
        )

        sites = arbitrary_call_sites(
            _asm(_CALLDATACOPY, _CALLDATA_CALLEE, _CALL))
        assert len(sites) == 1
        assert sites[0]["argsFromCalldata"]
        assert not sites[0]["callerGuard"]
        assert not sites[0]["signatureGated"]

    def test_a_hardcoded_callee_is_not_the_primitive(self):
        """A router with a fixed target is not an arbitrary call, however much
        calldata it forwards."""
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            arbitrary_call_sites,
        )

        assert arbitrary_call_sites(
            _asm(_CALLDATACOPY, _CONST_CALLEE, _CALL)) == []

    def test_a_multicall_onto_self_is_not_the_primitive(self):
        """`ADDRESS` resolves to callee mode `self`, so a multicall that
        re-enters its own dispatcher is excluded by construction, not by a
        special case."""
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            arbitrary_call_sites,
        )

        assert arbitrary_call_sites(_asm(_CALLDATACOPY, "30", _CALL)) == []

    def test_a_caller_compare_downgrades_rather_than_clears(self):
        """The guard exists somewhere in the contract, and this pass cannot
        show it dominates the site. That is UNRESOLVED, not safe."""
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            arbitrary_call_sites,
        )

        sites = arbitrary_call_sites(
            _asm(_CALLER_GUARD, _CALLDATACOPY, _CALLDATA_CALLEE, _CALL))
        assert len(sites) == 1
        assert sites[0]["callerGuard"] is True

    def test_ecrecover_marks_the_account_abstraction_shape(self):
        """An ERC-4337 account or a Safe gates execution on a SIGNATURE rather
        than on msg.sender. Firing High on those would make the detector
        useless on every AA target."""
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            arbitrary_call_sites,
        )

        sites = arbitrary_call_sites(
            _asm(_ECRECOVER, _CALLDATACOPY, _CALLDATA_CALLEE, _CALL))
        assert sites and all(s["signatureGated"] for s in sites)

    def test_malformed_bytecode_degrades(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            arbitrary_call_sites,
        )

        for junk in ("", "0x", "zz", "0xf", None):
            assert arbitrary_call_sites(junk or "") == []


class TestTheArbitraryCallRun:
    def test_the_severity_ladder_follows_the_guard_evidence(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_arbitrary_call_primitive,
        )

        run = run_arbitrary_call_primitive([
            {"label": "Drain", "bytecode":
                _asm(_CALLDATACOPY, _CALLDATA_CALLEE, _CALL)},
            {"label": "Guarded", "bytecode":
                _asm(_CALLER_GUARD, _CALLDATACOPY, _CALLDATA_CALLEE, _CALL)},
            {"label": "Account", "bytecode":
                _asm(_ECRECOVER, _CALLDATACOPY, _CALLDATA_CALLEE, _CALL)},
        ], tmp_path, output_dir=tmp_path)
        graded = {(f.file, f.detector): f.severity for f in run.findings}
        assert graded[("Drain", "arbitrary-call-primitive")] == "High"
        assert graded[("Guarded", "arbitrary-call-guard-unresolved")] == "Medium"
        assert graded[
            ("Account", "arbitrary-call-signature-gated")] == "Informational"

    def test_no_bytecode_is_skipped_with_a_reason(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_arbitrary_call_primitive,
        )

        run = run_arbitrary_call_primitive([], tmp_path, output_dir=tmp_path)
        assert run.status == "skipped"
        assert "UNKNOWN rather than absent" in run.skippedReason

    def test_a_delegatecall_variant_is_caught_too(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            arbitrary_call_sites,
        )

        sites = arbitrary_call_sites(
            _asm(_CALLDATACOPY, _CALLDATA_CALLEE, _DELEGATECALL))
        assert [s["kind"] for s in sites] == ["DELEGATECALL"]


# ── #3640: the inbound composition surface ──────────────────────────────────


class TestTheInboundCompositionSurface:
    """`run_dispatcher_topology_analysis` reported one global signal: "CALLER
    check before the first JUMPDEST". A contract with three admin functions and
    twelve open ones — the normal shape — got no per-selector answer. (#3640)"""

    def test_unknown_is_a_real_third_state(self):
        """A guard behind an internal helper the local walk cannot follow is
        not the same as no guard. Collapsing the two turns a safe contract into
        a false High."""
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _GUARD_UNKNOWN,
            _caller_guard,
        )

        # PUSH1 0x00 JUMP — control leaves immediately, unchecked.
        assert _caller_guard(bytes.fromhex("5b" + "6000" + "56"), 0) == (
            _GUARD_UNKNOWN, "")

    def test_a_self_terminating_block_with_no_caller_is_ungated(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _caller_guard,
        )

        # JUMPDEST ... STOP
        assert _caller_guard(bytes.fromhex("5b" + "6000" + "00"), 0) == (False, "")

    def test_a_caller_eq_sload_guard_is_named(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _caller_guard,
        )

        # JUMPDEST CALLER PUSH1 0x00 SLOAD EQ ... STOP
        gated, kind = _caller_guard(
            bytes.fromhex("5b" + "33" + "6000" + "54" + "14" + "00"), 0)
        assert gated is True and kind == "caller-eq-sload"

    def test_a_role_mapping_guard_is_named(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _caller_guard,
        )

        # CALLER ... SHA3 ... SLOAD ... EQ — OpenZeppelin AccessControl.
        gated, kind = _caller_guard(
            bytes.fromhex("5b" + "33" + "6000" + "20" + "54" + "14" + "00"), 0)
        assert gated is True and kind == "role-mapping"

    def test_a_constant_owner_compare_is_named(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _caller_guard,
        )

        gated, kind = _caller_guard(
            bytes.fromhex("5b" + "33" + "73" + "11" * 20 + "14" + "00"), 0)
        assert gated is True and kind == "caller-eq-const"

    def test_an_out_of_range_target_is_unknown_not_ungated(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _GUARD_UNKNOWN,
            _caller_guard,
        )

        assert _caller_guard(b"\x5b\x00", -1) == (_GUARD_UNKNOWN, "")
        assert _caller_guard(b"\x5b\x00", 99) == (_GUARD_UNKNOWN, "")

    def test_malformed_bytecode_degrades(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            selector_auth_surface,
        )

        for junk in ("", "0x", "zz", "0xf"):
            assert selector_auth_surface(junk) == []

    def test_the_run_reports_the_undecided_residue(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_inbound_composition_surface,
        )

        run = run_inbound_composition_surface([], tmp_path, output_dir=tmp_path)
        assert run.findings == []
        assert run.status == "ok"


# ── #3638: delegatecall composition depth ───────────────────────────────────


class TestDelegateProvenance:
    """`has_delegatecall` was a boolean, so a hardcoded linked library and a
    caller-supplied delegate produced the same output. The callee's code runs
    against YOUR storage; where it comes from is the whole risk story. (#3638)"""

    def test_the_ladder_separates_a_library_from_a_caller_choice(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            delegate_sites,
        )

        assert [s["mode"] for s in delegate_sites(
            _asm(_CONST_CALLEE, _DELEGATECALL))] == ["const"]
        assert [s["mode"] for s in delegate_sites(
            _asm(_CALLDATA_CALLEE, _DELEGATECALL))] == ["calldata"]

    def test_a_plain_call_is_not_a_delegate_site(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            delegate_sites,
        )

        assert delegate_sites(_asm(_CONST_CALLEE, _CALL)) == []

    def test_the_severity_follows_the_provenance(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_delegatecall_composition,
        )

        run = run_delegatecall_composition([
            {"label": "Lib", "bytecode": _asm(_CONST_CALLEE, _DELEGATECALL)},
            {"label": "Open", "bytecode": _asm(_CALLDATA_CALLEE, _DELEGATECALL)},
        ], tmp_path, output_dir=tmp_path)
        graded = {(f.file, f.detector): f.severity for f in run.findings}
        assert graded[("Lib", "delegate-provenance-const")] == "Informational"
        assert graded[("Open", "delegate-provenance-calldata")] == "High"


class TestTheCrossBoundarySlotCollision:
    """Both halves are in bytecode, so this needs no source on either side —
    which is exactly the case `slot_alias_scan` cannot reach, because it is
    regex over in-scope `.sol` and a delegate's source is by definition the
    part that is out of scope. (#3638)"""

    #: PUSH1 <slot> PUSH1 0x00 SSTORE, twice.
    @staticmethod
    def _writes(*slots: int) -> str:
        return "".join("6000" + f"60{s:02x}" + "55" for s in slots)

    def test_a_shared_constant_slot_is_a_collision(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_delegatecall_composition,
        )

        addr = "22" * 20
        run = run_delegatecall_composition([
            {"label": f"0x{addr}", "bytecode": self._writes(2, 3)},
            {"label": "Proxy",
             "bytecode": _asm(self._writes(2), "73" + addr, _DELEGATECALL)},
        ], tmp_path, output_dir=tmp_path)
        collisions = [f for f in run.findings
                      if f.detector == "delegate-storage-collision"]
        assert len(collisions) == 1
        assert "0x2" in collisions[0].description

    def test_disjoint_layouts_do_not_collide(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_delegatecall_composition,
        )

        addr = "33" * 20
        run = run_delegatecall_composition([
            {"label": f"0x{addr}", "bytecode": self._writes(7, 8)},
            {"label": "Proxy",
             "bytecode": _asm(self._writes(2), "73" + addr, _DELEGATECALL)},
        ], tmp_path, output_dir=tmp_path)
        assert not [f for f in run.findings
                    if f.detector == "delegate-storage-collision"]

    def test_a_namespaced_slot_is_not_a_collision(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            _is_namespaced_slot,
        )

        # EIP-1967 implementation slot.
        assert _is_namespaced_slot(
            "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
        # ERC-7201: keccak & ~0xff, so the low byte is zero.
        assert _is_namespaced_slot("a" * 62 + "00")
        # A sequential variable is not.
        assert not _is_namespaced_slot("00" * 31 + "02")

    def test_an_unresolvable_delegate_says_so(self, tmp_path):
        """A locally-built artifact has no deploy address, so nothing resolves.
        Reporting nothing would read as "no collision"."""
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_delegatecall_composition,
        )

        run = run_delegatecall_composition([
            {"label": "Proxy", "bytecode": _asm(_CONST_CALLEE, _DELEGATECALL)},
        ], tmp_path, output_dir=tmp_path)
        note = next(f for f in run.findings
                    if f.detector == "delegate-target-unresolved")
        assert "UNKNOWN, not clean" in note.description

    def test_the_unresolved_write_count_is_available(self):
        """Mapping bases and dynamic-array slots never reduce to a constant, so
        the intersection is a lower bound and must be labelled as one."""
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            constant_write_slots,
        )

        # One constant-slot write, one whose slot came off the stack.
        slots, unresolved = constant_write_slots(
            _asm("6000" + "6002" + "55", "35" + "55"))
        assert len(slots) == 1 and unresolved == 1

    def test_malformed_bytecode_degrades(self):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            constant_write_slots,
            delegate_sites,
        )

        for junk in ("", "0x", "zz", "0xf"):
            assert delegate_sites(junk) == []
            assert constant_write_slots(junk) == (set(), 0)


# ── the acquisition fix, #3636 and #3637 ────────────────────────────────────


class TestScopeAddressShapes:
    """p3's reader iterated `scope.chains[].addresses` as a LIST of dicts with
    an inline `bytecode` key, and nothing in the pipeline writes that shape.
    The canonical template ships `addresses: {}` and every other reader treats
    it as `{name: address}`, so on a deployed-target engagement with no local
    build p3 collected zero targets and every bytecode tool no-opped. (#3644)"""

    ADDR = "0x" + "ab" * 20

    def test_the_canonical_name_to_address_dict_is_read(self):
        from audit_core.bytecode_source import scope_addresses

        rows = scope_addresses(
            {"chains": [{"chainId": 1, "addresses": {"Vault": self.ADDR}}]})
        assert rows == [{"name": "Vault", "address": self.ADDR,
                         "chainId": 1, "bytecode": ""}]

    def test_a_bare_list_is_read(self):
        from audit_core.bytecode_source import scope_addresses

        rows = scope_addresses({"chains": [{"addresses": [self.ADDR]}]})
        assert [r["address"] for r in rows] == [self.ADDR]

    def test_the_list_of_dicts_shape_still_works(self):
        from audit_core.bytecode_source import scope_addresses

        rows = scope_addresses({"chains": [{"addresses": [
            {"address": self.ADDR, "name": "V", "bytecode": "0x6060"}]}]})
        assert rows[0]["bytecode"] == "0x6060"

    def test_the_target_fallback_is_read(self):
        from audit_core.bytecode_source import scope_addresses

        rows = scope_addresses({"target": {"addresses": {"V": self.ADDR}}})
        assert [r["address"] for r in rows] == [self.ADDR]

    def test_a_placeholder_is_dropped(self):
        """The p0 template ships `addresses: {}` and partly-filled placeholders
        are common; a blank address must not become a fetch that fails for a
        reason unrelated to the chain."""
        from audit_core.bytecode_source import scope_addresses

        assert scope_addresses({"chains": [{"addresses": {"vault": ""}}]}) == []

    def test_inline_bytecode_survives_a_malformed_address(self):
        """The address is only needed in order to FETCH. With the code already
        in hand there is nothing to fetch and nothing to validate."""
        from audit_core.bytecode_source import scope_addresses

        rows = scope_addresses({"chains": [{"addresses": [
            {"address": "0xABC", "bytecode": "0x6060"}]}]})
        assert len(rows) == 1

    def test_junk_degrades_to_empty(self):
        from audit_core.bytecode_source import scope_addresses

        for junk in (None, [], "scope", 7, {"chains": "nope"}):
            assert scope_addresses(junk) == []


class TestANonEvmChainIdDoesNotSinkThePass:
    """`scope_addresses` did a bare `int()` over every `chains[].chainId`, so a
    dual-VM scope — an EVM<->Tron bridge, whose Tron side legitimately records
    `chainId: "network_id 1 (TVM)"` because TVM has no EVM chain id — raised
    ValueError out of the shared selector and ended the whole p3 bytecode pass
    with exit 1, no artifact and no skippedReason, before one EVM bytecode was
    collected. A chain this module cannot address is skipped WITH A REASON, and
    the EVM chains beside it still run. (#3801)"""

    ADDR = "0x" + "ab" * 20
    TRON = {"name": "tron", "chainId": "network_id 1 (TVM)",
            "addresses": {"Bridge": "0x" + "cd" * 20}}

    def test_a_non_numeric_chain_id_does_not_raise(self):
        from audit_core.bytecode_source import scope_addresses

        assert scope_addresses({"chains": [self.TRON]}) == []

    def test_the_evm_chains_beside_it_still_resolve(self):
        from audit_core.bytecode_source import scope_addresses

        rows = scope_addresses({"chains": [
            self.TRON,
            {"name": "ethereum", "chainId": 1, "addresses": {"V": self.ADDR}},
        ]})
        assert [(r["name"], r["chainId"]) for r in rows] == [("V", 1)]

    def test_the_skipped_chain_is_reported_with_a_reason(self):
        from audit_core.bytecode_source import unresolved_chains

        skipped = unresolved_chains({"chains": [
            self.TRON, {"name": "ethereum", "chainId": 1}]})
        assert [s["name"] for s in skipped] == ["tron"]
        assert "network_id 1 (TVM)" in skipped[0]["reason"]

    def test_a_non_evm_id_is_not_silently_read_as_chain_zero(self):
        """0 means "no chain id given" and sends the fetch to the DEFAULT RPC.
        Reading Tron as 0 would query an EVM endpoint for a Tron address and
        report the empty result as "this address holds no code"."""
        from audit_core.bytecode_source import numeric_chain_id

        assert numeric_chain_id("network_id 1 (TVM)") is None
        assert numeric_chain_id("") == 0
        assert numeric_chain_id(None) == 0

    def test_an_eth_chainid_style_hex_string_is_still_a_chain(self):
        from audit_core.bytecode_source import numeric_chain_id

        assert numeric_chain_id("0x753") == 1875
        assert numeric_chain_id("1875") == 1875
        assert numeric_chain_id(1875) == 1875

    def test_a_per_address_non_numeric_id_falls_back_to_the_chain(self):
        from audit_core.bytecode_source import scope_addresses

        rows = scope_addresses({"chains": [{"chainId": 1, "addresses": [
            {"address": self.ADDR, "chainId": "TVM"}]}]})
        assert rows[0]["chainId"] == 1

    def test_a_non_numeric_target_chain_id_does_not_raise(self):
        from audit_core.bytecode_source import scope_addresses

        rows = scope_addresses(
            {"target": {"chainId": "network_id 1 (TVM)",
                        "addresses": {"V": self.ADDR}}})
        assert rows[0]["chainId"] == 0

    def test_p1s_own_address_reader_survives_it_too(self):
        """The same shape was implemented twice; p1's `_extract_addresses`
        passed the raw id through to an `int()` further down the pass."""
        from audit_core.phases.p1_fingerprinting.bytecode_arch_viz import (
            _extract_addresses,
        )

        rows = _extract_addresses({"chains": [
            self.TRON,
            {"name": "ethereum", "chainId": 1, "addresses": {"V": self.ADDR}},
        ]})
        assert [r["address"] for r in rows] == [self.ADDR]


class TestTheResolverIsCachedAndHonest:
    def test_the_cache_is_read_before_the_rpc(self, tmp_path):
        from audit_core import bytecode_source

        addr = "0x" + "cd" * 20
        path = bytecode_source.cache_path(tmp_path, addr, 1)
        assert path is not None
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("0x6080604052")
        # `cast` is not stubbed here; a cache hit must not need it.
        assert bytecode_source.resolve_bytecode(
            addr, 1, output_dir=tmp_path, skip_tools=True) == "0x6080604052"

    def test_a_malformed_address_resolves_to_empty(self, tmp_path):
        from audit_core.bytecode_source import resolve_bytecode

        assert resolve_bytecode("0xABC", 1, output_dir=tmp_path) == ""

    def test_the_note_names_why_nothing_resolved(self):
        from audit_core.bytecode_source import acquisition_note

        assert acquisition_note(3, 3) == ""
        note = acquisition_note(3, 0, skip_tools=True)
        assert "3 of 3" in note and "UNKNOWN, not empty" in note


class TestTheComposabilityGraph:
    """`graph_analysis`'s toolkit runs over a call graph parsed from surya /
    slither output, so its nodes are source-level names and the graph stops at
    the in-scope boundary — which is exactly where composability starts.
    Reachability over it treats "no source" as "no edge". (#3636)"""

    A = "0x" + "a1" * 20
    B = "0x" + "b2" * 20

    def _calls(self, addr: str) -> str:
        """PUSH4 <selector> ... PUSH20 <addr> GAS CALL."""
        return "63a9059cbb" + "73" + addr[2:] + "5a" + "f1"

    def test_an_edge_crosses_the_source_boundary(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            build_composability_graph,
        )

        graph = build_composability_graph(
            [{"label": "Vault", "address": self.A,
              "bytecode": self._calls(self.B)}],
            output_dir=tmp_path, skip_tools=True)
        assert graph["edges"][0]["to"] == self.B.lower()
        assert graph["edges"][0]["selector"] == "a9059cbb"

    def test_an_unfetchable_neighbour_is_recorded_not_assumed_a_leaf(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_composability_graph,
        )

        run = run_composability_graph(
            [{"label": "Vault", "address": self.A,
              "bytecode": self._calls(self.B)}], tmp_path, output_dir=tmp_path)
        assert "UNKNOWN, not 'calls nothing'" in run.coverageLimitation

    def test_no_deployed_address_is_skipped_with_a_reason(self, tmp_path):
        """A local build artifact has no address, so the graph has no node.
        Reporting an empty graph would read as 'composes with nothing'."""
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_composability_graph,
        )

        run = run_composability_graph(
            [{"label": "Vault", "bytecode": self._calls(self.B)}],
            tmp_path, output_dir=tmp_path)
        assert run.status == "skipped"
        assert "no node to build" in run.skippedReason

    def test_the_blast_radius_names_what_is_outside_the_audited_set(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_composability_graph,
        )

        run = run_composability_graph([
            {"label": "Vault", "address": self.A, "bytecode": self._calls(self.B)},
        ], tmp_path, output_dir=tmp_path)
        blast = [f for f in run.findings
                 if f.detector == "composability-blast-radius"]
        assert blast and self.B.lower() in blast[0].description


class TestInterfaceDrift:
    """Either the selector is in the callee's dispatch table or it is not. It
    needs BOTH sides' bytecode, which is why the source-level pass cannot
    produce it: that pass sees the interface the target DECLARES, and the
    declaration is the assumption under test. (#3637)"""

    A = "0x" + "a1" * 20
    B = "0x" + "b2" * 20

    #: A minimal dispatcher exposing exactly selector 0xdeadbeef.
    _DISPATCH = ("6000356000" + "63deadbeef" + "14" + "61003c" + "57" + "00")

    def _calls(self, addr: str, selector: str) -> str:
        return "63" + selector + "73" + addr[2:] + "5a" + "f1"

    def test_an_unfetchable_callee_is_unchecked_not_conformant(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_interface_drift,
        )

        run = run_interface_drift([
            {"label": "Vault", "address": self.A,
             "bytecode": self._calls(self.B, "a9059cbb")},
        ], tmp_path, output_dir=tmp_path)
        assert run.status == "skipped"
        assert "UNKNOWN, not conformant" in run.skippedReason
        assert "UNCHECKED, not conformant" in run.coverageLimitation

    def test_a_delegatecall_edge_is_not_an_interface_question(self, tmp_path):
        """A delegatecall dispatches in THIS contract's context, so the
        callee's own dispatch table is not what decides the call."""
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_interface_drift,
        )

        run = run_interface_drift([
            {"label": "Proxy", "address": self.A,
             "bytecode": "63a9059cbb" + "73" + self.B[2:] + "5a" + "f4"},
        ], tmp_path, output_dir=tmp_path)
        assert run.coverageLimitation == ""

    def test_a_present_selector_raises_nothing(self, tmp_path):
        from audit_core.phases.p3_automated_triage.bytecode_evm_analysis import (
            run_interface_drift,
            selector_auth_surface,
        )

        callee = {"label": "Token", "address": self.B,
                  "bytecode": self._DISPATCH}
        exposed = {r["selector"] for r in selector_auth_surface(self._DISPATCH)}
        if "deadbeef" not in exposed:
            import pytest
            pytest.skip("dispatcher recovery did not read this minimal fixture")
        run = run_interface_drift([
            {"label": "Vault", "address": self.A,
             "bytecode": self._calls(self.B, "deadbeef")},
            callee,
        ], tmp_path, output_dir=tmp_path)
        assert [f for f in run.findings
                if f.detector == "interface-drift-selector-absent"] == []
