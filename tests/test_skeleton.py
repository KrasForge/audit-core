"""Tests for the signature-level source skeleton (p1)."""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.skeleton import (
    run_skeleton,
    skeletonize,
    skeletonize_solidity,
)
from audit_core.render import render

_SRC = '''// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./IThing.sol";

/// @title Vault
/// @notice holds tokens
contract Vault is IThing {
    address public owner;
    mapping(address => uint256) public balances;

    event Deposit(address indexed who, uint256 amount);
    error NotOwner();
    struct Position { uint256 shares; }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    /// @notice deposit
    /// @dev a "}" in a string and a // fake comment with { brace
    function deposit(uint256 amount) external returns (bool) {
        balances[msg.sender] += amount;  // real { comment } here
        return true;
    }

    function view1() external view returns (uint256) { return 1; }
}

interface IThing {
    function doIt(uint256 x) external returns (bool);
}
'''


class TestSkeletonize:
    def test_bodies_elided_signatures_kept(self):
        out = skeletonize_solidity(_SRC)
        assert "function deposit(uint256 amount) external returns (bool) {" in out
        assert "balances[msg.sender] +=" not in out          # body gone
        assert "/* 2 lines */" in out                        # deposit body was 2 lines
        assert "modifier onlyOwner() {" in out and "revert NotOwner();" not in out

    def test_declarations_and_natspec_preserved(self):
        out = skeletonize_solidity(_SRC)
        assert "/// @title Vault" in out and "/// @notice deposit" in out
        assert "address public owner;" in out
        assert "event Deposit(address indexed who, uint256 amount);" in out
        assert "struct Position { uint256 shares; }" in out
        assert 'import "./IThing.sol";' in out

    def test_braces_in_strings_and_comments_dont_break_matching(self):
        # The `"}"` in the NatSpec and `{ comment }` in the body must not
        # mis-terminate the deposit body — view1 must still be present after it.
        out = skeletonize_solidity(_SRC)
        assert "function view1() external view returns (uint256)" in out
        assert "return 1;" not in out                         # its 1-line body elided

    def test_interface_function_kept_whole(self):
        out = skeletonize_solidity(_SRC)
        assert "function doIt(uint256 x) external returns (bool);" in out

    def test_no_members_passthrough(self):
        plain = "pragma solidity ^0.8.0;\nlibrary L { uint256 constant X = 1; }\n"
        assert skeletonize_solidity(plain) == plain


_RUST = '''use anchor_lang::prelude::*;

declare_id!("Fg6PaFpoGXkYsidMpWTK6W2BeZ7FEfcYkg476zPFsLnS");

/// The vault program.
#[program]
pub mod vault {
    /// Deposit into the vault.
    pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {
        let v = &mut ctx.accounts.vault;
        require!(amount > 0, ErrorCode::Zero);
        v.total += amount;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub signer: Signer<'info>,
}
'''

_MOVE = '''module 0x1::coin {
    struct Coin has key { value: u64 }
    public fun value(c: &Coin): u64 { c.value }
    public entry fun mint(account: &signer, amount: u64) {
        let c = Coin { value: amount };
        move_to(account, c);
    }
}
'''


class TestSkeletonizeOtherLangs:
    def test_rust_elides_fn_bodies_keeps_lifetimes(self):
        out = skeletonize(_RUST, ".rs")
        # body gone, signature + doc comment kept
        assert "pub fn deposit(ctx: Context<Deposit>, amount: u64) -> Result<()> {" in out
        assert "/// Deposit into the vault." in out
        assert "v.total += amount;" not in out
        assert "/* 4 lines */" in out
        # lifetimes must NOT be swallowed as strings, struct fields preserved
        assert "pub struct Deposit<'info> {" in out
        assert "pub vault: Account<'info, Vault>," in out
        # the `mod` block brace is kept (not a member), fields inside survive
        assert "pub mod vault {" in out

    def test_move_elides_fun_keeps_struct(self):
        out = skeletonize(_MOVE, ".move")
        assert "struct Coin has key { value: u64 }" in out    # struct body kept
        assert "public fun value(c: &Coin): u64 { /* … */ }" in out
        assert "public entry fun mint(account: &signer, amount: u64) {" in out
        assert "move_to(account, c);" not in out              # body elided

    def test_unknown_suffix_passthrough(self):
        assert skeletonize("anything { with } braces", ".txt") == "anything { with } braces"


_FUNC = '''#pragma version >=0.4.0;

;; storage layout: seqno
global int ctx_seqno;

int muldiv(int a, int b, int c) inline {
    return a * b / c;
}

{- a block comment with a stray } brace and { another -}
() recv_internal(int balance, int msg_value, cell in_msg, slice in_body) impure {
    int op = in_body~load_uint(32);
    if (op == 1) {
        ctx_seqno += 1;
    }
    return ();
}

int get_seqno() method_id {
    return ctx_seqno;
}

int builtin() asm "ADD";
'''

_TACT = '''import "@stdlib/deploy";

message Deposit { amount: Int as coins; }

contract Vault with Deployable {
    owner: Address;
    total: Int as coins = 0;

    init(owner: Address) {
        self.owner = owner;
    }

    receive(msg: Deposit) {
        self.total = self.total + msg.amount;
    }

    get fun balance(): Int {
        return self.total;
    }
}
'''


class TestSkeletonizeTon:
    def test_func_elides_top_level_bodies(self):
        out = skeletonize(_FUNC, ".fc")
        # every top-level {…} body elided, signatures + pragma + globals kept
        assert "int muldiv(int a, int b, int c) inline { /* 1 lines */ }" in out
        assert "#pragma version >=0.4.0;" in out
        assert "global int ctx_seqno;" in out
        assert "return a * b / c;" not in out
        # nested `if {}` inside recv_internal collapses into the one body block
        assert "recv_internal" in out and "ctx_seqno += 1;" not in out
        assert "/* 5 lines */" in out
        # bodyless `asm` function (ends in `;`) kept whole
        assert 'int builtin() asm "ADD";' in out

    def test_func_block_comment_braces_dont_break_matching(self):
        # The `{- ... } ... { ... -}` comment sits *between* two functions; if its
        # stray braces leaked into matching, get_seqno below it would be mangled.
        out = skeletonize(_FUNC, ".fc")
        assert "{- a block comment with a stray } brace and { another -}" in out
        assert "int get_seqno() method_id { /* 1 lines */ }" in out
        assert ".func file" not in out  # sanity: no accidental corruption

    def test_func_and_fc_share_language(self):
        assert skeletonize(_FUNC, ".func") == skeletonize(_FUNC, ".fc")

    def test_tact_elides_members_keeps_contract_and_message(self):
        out = skeletonize(_TACT, ".tact")
        assert "message Deposit { amount: Int as coins; }" in out   # kept whole
        assert "contract Vault with Deployable {" in out
        assert "owner: Address;" in out                             # field kept
        assert "init(owner: Address) { /* 1 lines */ }" in out
        assert "receive(msg: Deposit) { /* 1 lines */ }" in out
        assert "get fun balance(): Int { /* 1 lines */ }" in out
        assert "self.total = self.total + msg.amount;" not in out


class TestRunSkeleton:
    def _repo(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Vault.sol").write_text(_SRC)
        # noise that must be excluded
        (tmp_path / "lib").mkdir()
        (tmp_path / "lib" / "OZ.sol").write_text("contract OZ { function f() public {} }")
        (tmp_path / "test").mkdir()
        (tmp_path / "test" / "Vault.t.sol").write_text("contract T { function tf() public {} }")
        return tmp_path

    def test_scope_and_stats(self, tmp_path):
        data = run_skeleton(self._repo(tmp_path))
        paths = {f["path"] for f in data["files"]}
        assert paths == {"src/Vault.sol"}                    # lib/ and test/ excluded
        assert data["totals"]["files"] == 1
        assert data["totals"]["reductionPct"] >= 0
        assert "contract Vault" in data["skeleton"]
        f = data["files"][0]
        assert "Vault" in f["contracts"] and "IThing" in f["contracts"]
        assert f["skeletonLines"] <= f["originalLines"]

    def test_picks_up_pack_languages(self, tmp_path):
        (tmp_path / "programs").mkdir()
        (tmp_path / "programs" / "lib.rs").write_text(_RUST)
        (tmp_path / "V.sol").write_text(_SRC)
        (tmp_path / "wallet.fc").write_text(_FUNC)
        (tmp_path / "Vault.tact").write_text(_TACT)
        # `target/` is build output and must be excluded like lib/out.
        (tmp_path / "target").mkdir()
        (tmp_path / "target" / "gen.rs").write_text("fn g() { let x = 1; }")
        data = run_skeleton(tmp_path)
        paths = {f["path"] for f in data["files"]}
        assert paths == {"programs/lib.rs", "V.sol", "wallet.fc", "Vault.tact"}
        assert "pub fn deposit(" in data["skeleton"]
        assert "/* 4 lines */" in data["skeleton"]
        # FunC file contributes elided bodies and a non-zero function count
        fc = next(f for f in data["files"] if f["path"] == "wallet.fc")
        assert fc["functions"] >= 3

    def test_render_produces_solidity_view(self, tmp_path):
        data = run_skeleton(self._repo(tmp_path))
        md = render("skeleton.json", data)
        assert "# Source skeleton" in md
        assert "```solidity" in md
        assert "function deposit(" in md

    def test_declarations_ignore_comments_and_strings(self, tmp_path):
        # Declaration keywords in comments / string literals must NOT be reported
        # as real declarations — only `helper` and `Real` are actually declared.
        src = (
            "// interface Foo\n"
            "/// @notice see contract Bandit\n"
            "library helper { function h() internal {} }\n"
            "contract Real {\n"
            '    string s = "library Ghost";\n'
            "}\n"
        )
        (tmp_path / "R.sol").write_text(src)
        data = run_skeleton(tmp_path)
        f = next(x for x in data["files"] if x["path"] == "R.sol")
        assert f["contracts"] == ["helper", "Real"]

    def test_functions_counts_only_elided_bodies(self, tmp_path):
        # Two bodyless interface stubs + a function-type state variable + one real
        # function → only the real body is elided, so functions == 1 (not 4).
        src = (
            "interface IStub {\n"
            "    function a(uint256 x) external returns (bool);\n"
            "    function b() external;\n"
            "}\n"
            "contract C {\n"
            "    function(uint256) external fnptr;\n"
            "    function real() external returns (uint256) {\n"
            "        return 1;\n"
            "    }\n"
            "}\n"
        )
        (tmp_path / "C.sol").write_text(src)
        data = run_skeleton(tmp_path)
        f = next(x for x in data["files"] if x["path"] == "C.sol")
        assert f["functions"] == 1

    def test_uppercase_hint_dir_excluded(self, tmp_path):
        # `_SKIP_HINTS` match must be case-insensitive: a capitalised `Mocks/`
        # directory is still recognised as out-of-scope test scaffolding.
        (tmp_path / "Mocks").mkdir()
        (tmp_path / "Mocks" / "M.sol").write_text(_SRC)
        (tmp_path / "Real.sol").write_text(_SRC)
        data = run_skeleton(tmp_path)
        assert {f["path"] for f in data["files"]} == {"Real.sol"}

    def test_scope_inscope_outofscope_honored(self, tmp_path):
        # An explicit engagement scope narrows the file set by path prefix.
        (tmp_path / "a").mkdir()
        (tmp_path / "a" / "A.sol").write_text(_SRC)
        (tmp_path / "b").mkdir()
        (tmp_path / "b" / "B.sol").write_text(_SRC)
        # outOfScope prefix drops b/
        drop_b = run_skeleton(tmp_path, {"outOfScope": ["b/"]})
        assert {f["path"] for f in drop_b["files"]} == {"a/A.sol"}
        # inScope prefix keeps only a/
        keep_a = run_skeleton(tmp_path, {"inScope": ["a/"]})
        assert {f["path"] for f in keep_a["files"]} == {"a/A.sol"}
        # no scope → both files present (unchanged default behaviour)
        both = run_skeleton(tmp_path)
        assert {f["path"] for f in both["files"]} == {"a/A.sol", "b/B.sol"}

    def test_walk_discovers_nested_and_prunes_deps(self, tmp_path):
        # Nested in-scope files are found; a `node_modules/` dep tree is pruned.
        (tmp_path / "src" / "deep").mkdir(parents=True)
        (tmp_path / "src" / "deep" / "D.sol").write_text(_SRC)
        (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
        (tmp_path / "node_modules" / "pkg" / "P.sol").write_text(
            "contract Pkg { function p() public {} }")
        data = run_skeleton(tmp_path)
        assert {f["path"] for f in data["files"]} == {"src/deep/D.sol"}


def test_blank_noncode_preserves_escaped_newline():
    from audit_core.phases.p1_fingerprinting.skeleton import _blank_noncode

    # A line-continuation `\<newline>` inside a string: the backslash is blanked
    # but the newline itself must be preserved (blanking is newline-preserving).
    src = 'a = "x\\\ny";\n'
    out = _blank_noncode(src)
    assert len(out) == len(src)                      # length preserved
    assert out.count("\n") == src.count("\n") == 2   # both newlines kept
    assert out[src.index("\n")] == "\n"              # the in-string newline stays


def test_cli_writes_skeleton(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    (tmp_path / "A.sol").write_text(_SRC)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv", ["audit-core", "skeleton", str(tmp_path), "--output-dir", str(out)])
    main()
    assert (out / "p1_fingerprinting" / "skeleton.json").is_file()
    assert (out / "p1_fingerprinting" / "skeleton.md").is_file()
    assert "function deposit(" in (out / "p1_fingerprinting" / "skeleton.md").read_text()


_RUST_ARRAY = '''pub fn verify(hash: [u8; 32], sig: &[u8]) -> bool {
    let mut acc = 0u8;
    for b in hash.iter() {
        acc ^= b;
    }
    acc == 0
}

pub fn ok(x: u64) -> u64 {
    x + 1
}
'''


class TestFixedSizeArraySignatures:
    def test_rust_fn_with_array_param_is_elided(self):
        # The `;` inside `[u8; 32]` was read as a bodyless-declaration
        # terminator, so `verify`'s whole body was copied into the skeleton
        # verbatim — and `[u8; 32]`/`[u8; 64]` pubkeys, hashes and signatures
        # are everywhere in Solana code, so the advertised token reduction
        # collapsed on exactly the biggest Rust files. (#2889)
        out = skeletonize(_RUST_ARRAY, ".rs")
        assert "pub fn verify(hash: [u8; 32], sig: &[u8]) -> bool { /* 5 lines */ }" in out
        assert "acc ^= b;" not in out                       # body gone
        assert "pub fn ok(x: u64) -> u64 { /* 1 lines */ }" in out

    def test_sway_fn_with_array_param_is_elided(self):
        # Same bug on `.sw`: `fn hash_it(data: [u64; 4])` passed through
        # unchanged instead of being skeletonized. (#2889)
        src = "fn hash_it(data: [u64; 4]) -> b256 {\n    let x = 1;\n    sha256(data)\n}\n"
        out = skeletonize(src, ".sw")
        assert "fn hash_it(data: [u64; 4]) -> b256 { /* 2 lines */ }" in out
        assert "sha256(data)" not in out

    def test_bodyless_stub_with_array_return_still_kept(self):
        # The depth-aware scan must not over-correct: a real trait stub ending
        # in `;` after an array return type has no body to elide. (#2889)
        src = (
            "trait Hasher {\n"
            "    fn digest(&self) -> [u8; 32];\n"
            "    fn go(&self) -> [u8; 4] { [0; 4] }\n"
            "}\n"
        )
        out = skeletonize(src, ".rs")
        assert "fn digest(&self) -> [u8; 32];" in out       # stub kept whole
        assert "fn go(&self) -> [u8; 4] { /* … */ }" in out

    def test_functions_count_includes_array_signature_fn(self, tmp_path):
        # `files[].functions` under-counted (1 instead of 2) because the array
        # -typed function was never elided. (#2889)
        (tmp_path / "lib.rs").write_text(_RUST_ARRAY)
        data = run_skeleton(tmp_path)
        f = next(x for x in data["files"] if x["path"] == "lib.rs")
        assert f["functions"] == 2


def test_functions_count_excludes_retained_struct_block_comment(tmp_path):
    """Regression (#1792 re-review): a retained struct whose body opens with a
    block comment must not inflate the elided-function count."""
    from audit_core.phases.p1_fingerprinting.skeleton import run_skeleton
    (tmp_path / "C.sol").write_text(
        "contract C {\n"
        "    struct S { /* a note */ uint256 a; uint256 b; }\n"
        "    function f() public { uint256 x = 1; }\n"
        "}\n"
    )
    data = run_skeleton(tmp_path)
    c = next(f for f in data["files"] if f["path"] == "C.sol")
    assert c["functions"] == 1


_RUST_NESTED_COMMENT = '''/* disabled for now
   /* nested note */
fn backdoor(ctx: Context) -> Result<()> { transfer_all(ctx); Ok(()) }
*/

fn live(x: u64) -> u64 {
    x + 1
}
'''


class TestNestedBlockComments:
    def test_rust_nested_comment_does_not_leak_dead_code(self):
        # `/* */` nests in Rust, but blanking closed at the first `*/`, so the
        # commented-out `fn backdoor` after the inner terminator was scanned as
        # live code and skeletonized — the reviewer sees a function that is not
        # in the compiled program. (#3141)
        out = skeletonize(_RUST_NESTED_COMMENT, ".rs")
        assert "fn backdoor(ctx: Context) -> Result<()> { /* … */ }" not in out
        # The dead body stays verbatim inside the comment — it is comment text.
        assert "{ transfer_all(ctx); Ok(()) }" in out
        assert "fn live(x: u64) -> u64 { /* 1 lines */ }" in out   # real fn still elided

    def test_rust_nested_comment_not_counted_as_a_function(self, tmp_path):
        # `files[].functions` counted the commented-out `fn` too, inflating the
        # per-file function count with code that does not exist. (#3141)
        (tmp_path / "lib.rs").write_text(_RUST_NESTED_COMMENT)
        data = run_skeleton(tmp_path)
        f = next(x for x in data["files"] if x["path"] == "lib.rs")
        assert f["functions"] == 1

    def test_rust_unbalanced_brace_in_nested_comment_does_not_eat_file(self):
        # Mirror case: an unbalanced `{` sitting after the inner `*/` but still
        # inside the outer comment made `_match_brace` run to EOF, so the whole
        # rest of the file was elided into one commented-out `fn dead` body and
        # the real `fn after` vanished from the skeleton entirely — code the
        # reviewer never sees is worse than a phantom one. (#3141)
        src = (
            "/* disabled\n"
            "   /* inner */\n"
            "fn dead() {\n"
            "    if x {\n"
            "*/\n"
            "fn after(x: u64) -> u64 {\n"
            "    x\n"
            "}\n"
        )
        out = skeletonize(src, ".rs")
        assert "fn after(x: u64) -> u64 { /* 1 lines */ }" in out
        assert "fn dead() { /* 5 lines */ }" not in out

    def test_sway_and_move_nest_block_comments_too(self):
        # Sway and Move are Rust-family: same nesting rule. (#3141)
        sway = "/* a /* b */\nfn dead() { evil(); }\n*/\nfn real() {\n    ok();\n}\n"
        assert "fn dead() { /* … */ }" not in skeletonize(sway, ".sw")
        move_src = "/* a /* b */\nfun dead() { evil(); }\n*/\nmodule M {\n}\n"
        assert "fun dead() { /* … */ }" not in skeletonize(move_src, ".move")

    def test_solidity_block_comments_still_do_not_nest(self):
        # Solidity does *not* nest `/* */`: code after the first `*/` is live and
        # must still be skeletonized — the fix must stay language-scoped. (#3141)
        src = "/* a /* b */\ncontract C {\n    function f() public {\n        g();\n    }\n}\n"
        out = skeletonize(src, ".sol")
        assert "function f() public { /* 1 lines */ }" in out

    def test_unterminated_nested_comment_degrades(self):
        # A malformed (never-closed) nested comment must degrade to "all comment",
        # not raise — graceful degradation on hand-written source. (#3141)
        out = skeletonize("/* open /* inner */\nfn x() { boom(); }\n", ".rs")
        assert "boom();" in out          # left verbatim, treated as comment text
        assert "{ /* … */ }" not in out


def test_blank_noncode_runs_once_per_file(tmp_path, monkeypatch):
    # `_skeletonize` and `_declarations` each blanked the same source
    # independently, so every file paid twice for the module's hottest
    # per-character loop (and a second transient `list(src)`) on every p1
    # run. (#3143)
    from audit_core.phases.p1_fingerprinting import skeleton as sk

    real, calls = sk._blank_noncode, []

    def counting(src, *args, **kwargs):
        calls.append(src)
        return real(src, *args, **kwargs)

    monkeypatch.setattr(sk, "_blank_noncode", counting)
    (tmp_path / "A.sol").write_text(_SRC)
    data = sk.run_skeleton(tmp_path)
    assert len(calls) == 1
    # ...and the shared blanking still produces the same artifact as before.
    f = next(x for x in data["files"] if x["path"] == "A.sol")
    assert f["contracts"] == ["Vault", "IThing"] and f["functions"] == 3


def test_uppercase_dep_dir_excluded(tmp_path):
    # `_SKIP_DIRS` was compared case-sensitively, so a vendored `Lib/` (the same
    # directory as `lib/` on macOS/Windows) was walked and skeletonized: the
    # skeleton, the token budget and `reductionPct` all covered third-party
    # code the engagement never scoped in. (#3147)
    (tmp_path / "Lib").mkdir()
    (tmp_path / "Lib" / "OZ.sol").write_text(_SRC)
    (tmp_path / "Target").mkdir()
    (tmp_path / "Target" / "Built.sol").write_text(_SRC)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.sol").write_text(_SRC)
    data = run_skeleton(tmp_path)
    assert {f["path"] for f in data["files"]} == {"src/A.sol"}
