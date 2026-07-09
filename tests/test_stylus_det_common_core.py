"""Targeted tests for the Stylus-specific detectors (reentrant-flag,
unchecked-interop-call, storage-layout-collision, msg-value-nonpayable).

The parametrized ``test_stylus_fixtures`` harness already proves every detector
flags its golden ``bad`` and stays quiet on its golden ``good``; these add
per-detector severity/confidence and edge-case assertions that are specific to
the Stylus surface (the opt-in ``reentrant`` feature, raw interop calls, manual
storage-layout upgrades, and the ``#[payable]`` gate).
"""

from __future__ import annotations

from pathlib import Path

from audit_core.stylus.checks.msg_value_in_nonpayable import DETECTOR as MSG_VALUE
from audit_core.stylus.checks.reentrancy_reentrant_flag import DETECTOR as REENTRANT_FLAG
from audit_core.stylus.checks.storage_layout_collision import DETECTOR as LAYOUT
from audit_core.stylus.checks.unchecked_interop_call import DETECTOR as INTEROP
from audit_core.stylus.detectors import DetectorContext


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def _reentrant_contract(body: str) -> DetectorContext:
    src = (
        "#[reentrant]\n"
        "use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};\n"
        "#[storage]\n#[entrypoint]\npub struct Vault {\n"
        "    balances: StorageMap<Address, U256>,\n}\n"
        "#[public]\nimpl Vault {\n"
        f"    pub fn withdraw(&mut self, to: Address, amount: U256) {{\n{body}\n    }}\n"
        "}\n"
    )
    return _ctx(src)


class TestReentrancyReentrantFlag:
    def test_flags_write_after_call_when_feature_enabled(self) -> None:
        findings = REENTRANT_FLAG.run(_reentrant_contract(
            "        let _ = call(self, to, &[]);\n"
            "        self.balances.setter(to).set(amount);"
        ))
        assert findings
        assert findings[0].severity == "high"
        assert findings[0].confidence == 0.55
        assert findings[0].category == "reentrant-flag"

    def test_quiet_when_state_written_before_call(self) -> None:
        findings = REENTRANT_FLAG.run(_reentrant_contract(
            "        self.balances.setter(to).set(amount);\n"
            "        let _ = call(self, to, &[]);"
        ))
        assert findings == []

    def test_quiet_without_reentrant_feature_even_with_bad_ordering(self) -> None:
        # Same vulnerable ordering as the flagged case, but with no Cargo.toml
        # feature and no #[reentrant] marker: the SDK's default guard applies.
        src = (
            "use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};\n"
            "#[storage]\n#[entrypoint]\npub struct Vault {\n"
            "    balances: StorageMap<Address, U256>,\n}\n"
            "#[public]\nimpl Vault {\n"
            "    pub fn withdraw(&mut self, to: Address, amount: U256) {\n"
            "        let _ = call(self, to, &[]);\n"
            "        self.balances.setter(to).set(amount);\n"
            "    }\n}\n"
        )
        assert REENTRANT_FLAG.run(_ctx(src)) == []


class TestUncheckedInteropCall:
    def test_flags_discarded_call_result(self) -> None:
        src = (
            "use stylus_sdk::prelude::*;\n"
            "fn route(target: Address, data: Bytes) {\n"
            "    let _ = call(self, target, &data);\n"
            "}\n"
        )
        findings = INTEROP.run(_ctx(src))
        assert findings
        assert findings[0].severity == "medium"
        assert findings[0].confidence == 0.5

    def test_quiet_when_result_is_handled(self) -> None:
        src = (
            "use stylus_sdk::prelude::*;\n"
            "fn route(target: Address, data: Bytes) {\n"
            "    let result = call(self, target, &data);\n"
            "    result.expect(\"call failed\");\n"
            "}\n"
        )
        assert INTEROP.run(_ctx(src)) == []

    def test_flags_delegate_call_and_static_call_too(self) -> None:
        for marker in ("delegate_call(self, target, &data)", "static_call(self, target, &data)"):
            src = f"let _ = {marker};\n"
            assert INTEROP.run(_ctx(src)), f"did not flag {marker}"


class TestStorageLayoutCollision:
    def test_flags_storage_struct_with_upgrade_signal(self) -> None:
        src = (
            "use stylus_sdk::{prelude::*, alloy_primitives::Address};\n"
            "#[storage]\n#[entrypoint]\npub struct Proxy {\n"
            "    implementation: StorageAddress,\n}\n"
            "#[public]\nimpl Proxy {\n"
            "    pub fn upgrade_to(&mut self, new_impl: Address) {\n"
            "        self.implementation.set(new_impl);\n"
            "    }\n}\n"
        )
        findings = LAYOUT.run(_ctx(src))
        assert findings
        assert findings[0].severity == "medium"
        assert findings[0].confidence == 0.4
        assert "Proxy" in findings[0].message

    def test_quiet_without_storage_struct(self) -> None:
        src = "fn upgrade_to(new_impl: Address) {\n    do_upgrade(new_impl);\n}\n"
        assert LAYOUT.run(_ctx(src)) == []

    def test_quiet_without_upgrade_signal(self) -> None:
        src = (
            "use stylus_sdk::{prelude::*, alloy_primitives::U256};\n"
            "#[storage]\n#[entrypoint]\npub struct Vault {\n"
            "    balance: StorageU256,\n}\n"
            "#[public]\nimpl Vault {\n"
            "    pub fn deposit(&mut self, amount: U256) {\n"
            "        self.balance.set(amount);\n"
            "    }\n}\n"
        )
        assert LAYOUT.run(_ctx(src)) == []


class TestMsgValueInNonpayable:
    def test_flags_msg_value_without_payable(self) -> None:
        src = (
            "use stylus_sdk::{prelude::*, msg};\n"
            "#[public]\nimpl Vault {\n"
            "    pub fn deposit(&mut self) {\n"
            "        let amount = msg::value();\n"
            "        let _ = amount;\n"
            "    }\n}\n"
        )
        findings = MSG_VALUE.run(_ctx(src))
        assert findings
        assert findings[0].severity == "medium"
        assert findings[0].confidence == 0.5
        assert findings[0].context == "deposit"

    def test_quiet_when_payable(self) -> None:
        src = (
            "use stylus_sdk::{prelude::*, msg};\n"
            "#[public]\nimpl Vault {\n"
            "    #[payable]\n"
            "    pub fn deposit(&mut self) {\n"
            "        let amount = msg::value();\n"
            "        let _ = amount;\n"
            "    }\n}\n"
        )
        assert MSG_VALUE.run(_ctx(src)) == []

    def test_quiet_when_value_not_read(self) -> None:
        src = (
            "use stylus_sdk::prelude::*;\n"
            "#[public]\nimpl Vault {\n"
            "    pub fn ping(&mut self) {\n"
            "        let _ = 1;\n"
            "    }\n}\n"
        )
        assert MSG_VALUE.run(_ctx(src)) == []
