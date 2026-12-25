"""``spec_claim_crosswalk`` — normative spec-vs-code crosswalk lens (BASANOS-224).

Joins ``p1`` ``basanos.facts-v1`` ``symbols`` (and repository constant
definitions) against normative claims stored in the engagement's
``engagement_airgap`` Noesis KB (:mod:`audit_core.substrates.airgap_kb`) with
``INV-01`` SHA-256 UTF-8 character span verification.

Capabilities:
- Extracts quantitative normative claims (durations like ``72h`` / ``7 days``,
  byte sizes, percentages/bps, numeric limits) and qualitative normative clauses
  (``MUST``, ``SHALL``, ``REQUIRED``, ``expires after``, ``at most``, etc.) from
  ingested RFCs, ADRs, whitepapers, and OpenAPI documents.
- Safely evaluates constant expressions in code (e.g. ``86400 * 7`` ->
  ``604800``, Solidity ``7 days`` -> ``604800``, ``72 * 3600`` -> ``259200``)
  using a restricted Python AST evaluator (never ``eval``).
- Verifies every linked ``Inv01Span`` SHA-256 digest against the underlying
  source document on disk (``INV-01`` integrity).
- Flags quantitative mismatches (e.g. spec ``72h`` = ``259200`` s vs. code
  ``86400 * 7`` = ``604800`` s) and wraps all target code snippets in
  ``<untrusted_target_code sha256="...">`` (``BASANOS-INV-03``).
- Provides :func:`crosswalk_for_spec_reconstruction` to feed quantitative and
  normative mismatches directly into ``p2`` ``spec-reconstruction``.
"""

from __future__ import annotations

import ast
import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core.agent_tools.envelope import strip_control_chars, wrap_untrusted_code
from audit_core.facts.schema import FactBundle
from audit_core.substrates.airgap_kb import AirgapKnowledgeBase, Inv01Span

# ── Unit & Quantitative Normalization ────────────────────────────────────────

_TIME_UNIT_SECONDS: dict[str, float] = {
    "s": 1.0,
    "sec": 1.0,
    "secs": 1.0,
    "second": 1.0,
    "seconds": 1.0,
    "m": 60.0,
    "min": 60.0,
    "mins": 60.0,
    "minute": 60.0,
    "minutes": 60.0,
    "h": 3600.0,
    "hr": 3600.0,
    "hrs": 3600.0,
    "hour": 3600.0,
    "hours": 3600.0,
    "d": 86400.0,
    "day": 86400.0,
    "days": 86400.0,
    "w": 604800.0,
    "wk": 604800.0,
    "wks": 604800.0,
    "week": 604800.0,
    "weeks": 604800.0,
}

_SIZE_UNIT_BYTES: dict[str, float] = {
    "b": 1.0,
    "byte": 1.0,
    "bytes": 1.0,
    "kb": 1000.0,
    "kib": 1024.0,
    "mb": 1_000_000.0,
    "mib": 1_048_576.0,
    "gb": 1_000_000_000.0,
    "gib": 1_073_741_824.0,
}

_TIME_QTY_RE = re.compile(
    r"(?<![A-Za-z0-9_])(\d+(?:_\d+)*(?:\.\d+)?)\s*"
    r"(seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|weeks?|wks?|[smhdw])(?![A-Za-z0-9_])",
    re.IGNORECASE,
)

_SIZE_QTY_RE = re.compile(
    r"(?<![A-Za-z0-9_])(\d+(?:_\d+)*(?:\.\d+)?)\s*"
    r"(bytes?|kib|kb|mib|mb|gib|gb)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)

_PCT_QTY_RE = re.compile(
    r"(?<![A-Za-z0-9_])(\d+(?:_\d+)*(?:\.\d+)?)\s*(%|percent|bps|basis points?)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)

_NORM_KEYWORD_RE = re.compile(
    r"\b(must|shall|required|expire[sd]?|expir(?:y|ation)|ttl|timeout|window|delay|"
    r"at most|at least|no more than|maximum|minimum|limit|cap|threshold|only|forbid|"
    r"never|always|invariant|rls|tenant)\b",
    re.IGNORECASE,
)

_STOPWORDS = frozenset({
    "the", "and", "for", "that", "this", "with", "from", "into", "must", "shall",
    "after", "before", "when", "then", "else", "true", "false", "none", "null",
    "const", "static", "final", "pub", "public", "private", "internal", "external",
    "uint256", "uint64", "uint32", "int64", "usize", "u64", "i64", "u32", "let",
    "var", "def", "function", "return", "all", "are", "not", "can", "will", "should",
    "any", "each", "have", "has", "been", "being", "than", "more", "less",
})

_TIME_DOMAIN_HINTS = frozenset({
    "expir", "ttl", "timeout", "duration", "window", "delay", "interval",
    "age", "lifetime", "period", "lease", "valid", "cooldown", "lock", "time", "sec",
})

# Patterns for extracting constant definitions from polyglot source lines
_CONST_LINE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Rust: pub const TOKEN_EXPIRY: u64 = 86400 * 7;
    re.compile(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const|static)\s+([A-Za-z_][A-Za-z0-9_]*)"
        r"(?:\s*:\s*[^=]+)?\s*=\s*([^;]+);"
    ),
    # Solidity: uint256 public constant TOKEN_EXPIRY = 86400 * 7;
    re.compile(
        r"^\s*(?:u?int\d*|address|bytes\d*)\s+(?:(?:public|private|internal|constant|immutable)\s+)+"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);"
    ),
    # TypeScript / JavaScript: export const TOKEN_EXPIRY: number = 86400 * 7;
    re.compile(
        r"^\s*(?:export\s+)?const\s+([A-Za-z_][A-Za-z0-9_]*)"
        r"(?:\s*:\s*[^=]+)?\s*=\s*([^;]+?)\s*;?\s*$"
    ),
    # Java: public static final long TOKEN_EXPIRY = 86400L * 7;
    re.compile(
        r"^\s*(?:public|private|protected)?\s*(?:static\s+)?final\s+[A-Za-z0-9_<>\[\]]+\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);"
    ),
    # C/C++: #define TOKEN_EXPIRY (86400 * 7) or constexpr uint64_t TOKEN_EXPIRY = 86400 * 7;
    re.compile(r"^\s*#define\s+([A-Z][A-Z0-9_]{2,})\s+(.+?)\s*$"),
    re.compile(
        r"^\s*(?:static\s+)?(?:constexpr|const)\s+[A-Za-z0-9_:<>]+\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);"
    ),
    # Python: TOKEN_EXPIRY: int = 86400 * 7  or  TOKEN_EXPIRY = 86400 * 7
    re.compile(
        r"^\s*([A-Z][A-Z0-9_]{2,}|[a-z_][a-z0-9_]*(?:ttl|expiry|timeout|duration|window|delay|limit|max|min)[a-z0-9_]*)"
        r"(?:\s*:\s*[^=]+)?\s*=\s*([^#\n]+)"
    ),
)

_CODE_EXTENSIONS = frozenset({
    ".py", ".rs", ".sol", ".vy", ".ts", ".tsx", ".js", ".jsx", ".mjs",
    ".java", ".kt", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".go",
})
_SKIP_DIRS = frozenset({
    ".git", "target", "build", "dist", "node_modules", "vendor", "third_party",
    "lib", ".venv", "venv", "__pycache__", "audit-output",
})


def _tokenize_identifier(text: str) -> set[str]:
    """Split snake_case, camelCase, and prose into normalized stem tokens."""
    expanded = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    raw_tokens = re.findall(r"[A-Za-z][A-Za-z0-9]*", expanded.lower())
    out: set[str] = set()
    for tok in raw_tokens:
        if len(tok) < 3 or tok in _STOPWORDS:
            continue
        out.add(tok)
        # Lightweight morphological stem so "expire"/"expires"/"expiry"/"expiration" & "tokens"/"token" align
        if tok.endswith("ies") and len(tok) > 4:
            out.add(tok[:-3] + "y")
        if tok.endswith("s") and len(tok) > 4 and not tok.endswith("ss"):
            out.add(tok[:-1])
        for suffix in ("ation", "ing", "ed", "es", "y"):
            if tok.endswith(suffix) and len(tok) - len(suffix) >= 4:
                out.add(tok[: -len(suffix)])
    return out


def _preprocess_numeric_expr(expr: str) -> tuple[str, str]:
    """Preprocess language-specific numeric syntax into a pure arithmetic expression.

    Returns ``(clean_expr, inferred_unit)``.
    """
    cleaned = expr.strip()
    # Strip trailing inline comments
    cleaned = re.split(r"(?://|#)", cleaned, maxsplit=1)[0].strip()
    inferred_unit = ""

    # Replace Solidity / human duration literals like `7 days`, `72 hours`, `30 minutes`
    def _replace_time(match: re.Match[str]) -> str:
        nonlocal inferred_unit
        num = match.group(1).replace("_", "")
        unit_key = match.group(2).lower()
        mult = _TIME_UNIT_SECONDS.get(unit_key)
        if mult is None:
            return match.group(0)
        inferred_unit = "seconds"
        return f"({num} * {int(mult)})"

    # Match explicit multi-char duration words inside code expressions (avoid matching bare single-char `d`/`m`/`s` variables)
    code_time_re = re.compile(
        r"\b(\d+(?:_\d+)*)\s+(seconds?|minutes?|hours?|days?|weeks?)\b",
        re.IGNORECASE,
    )
    cleaned = code_time_re.sub(_replace_time, cleaned)

    # Strip Rust / C / Java numeric type suffixes: 86400u64, 7_usize, 86400L, 100ULL
    cleaned = re.sub(
        r"\b(\d+(?:_\d+)*)(?:_?(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize|ull|ll|ul|u|l))\b",
        r"\1",
        cleaned,
        flags=re.IGNORECASE,
    )
    # Remove underscores inside numeric literals
    cleaned = re.sub(r"(?<=\d)_(?=\d)", "", cleaned)
    return cleaned, inferred_unit


def safe_eval_numeric_expr(expr: str) -> tuple[int | float | None, str]:
    """Safely evaluate a pure constant arithmetic expression without ``eval``.

    Supports integer/float constants, ``+``, ``-``, ``*``, ``/``, ``//``, ``**``,
    ``<<``, ``>>``, parentheses, Solidity time units (``7 days``), and Rust/C/Java
    numeric suffixes (``86400u64 * 7``).
    """
    cleaned, inferred_unit = _preprocess_numeric_expr(expr)
    if not cleaned or len(cleaned) > 120:
        return None, ""
    try:
        tree = ast.parse(cleaned, mode="eval")
    except SyntaxError:
        return None, ""

    def _eval_node(node: ast.AST) -> int | float:
        if isinstance(node, ast.Expression):
            return _eval_node(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.UnaryOp):
            val = _eval_node(node.operand)
            if isinstance(node.op, ast.UAdd):
                return +val
            if isinstance(node.op, ast.USub):
                return -val
            raise ValueError("unsupported unary op")
        if isinstance(node, ast.BinOp):
            left = _eval_node(node.left)
            right = _eval_node(node.right)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.Div):
                if right == 0:
                    raise ValueError("division by zero")
                res = left / right
                return int(res) if res.is_integer() else res
            if isinstance(node.op, ast.FloorDiv):
                if right == 0:
                    raise ValueError("division by zero")
                return left // right
            if isinstance(node.op, ast.Pow):
                if abs(right) > 64:
                    raise ValueError("exponent too large")
                return left**right
            if isinstance(node.op, ast.LShift) and isinstance(left, int) and isinstance(right, int):
                if 0 <= right <= 64:
                    return left << right
                raise ValueError("shift too large")
            if isinstance(node.op, ast.RShift) and isinstance(left, int) and isinstance(right, int):
                if 0 <= right <= 64:
                    return left >> right
                raise ValueError("shift too large")
            raise ValueError("unsupported binary op")
        raise ValueError("non-constant AST node")

    try:
        value = _eval_node(tree)
    except (ValueError, OverflowError, ZeroDivisionError):
        return None, ""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return value, inferred_unit


@dataclass(frozen=True, slots=True)
class ExtractedQuantity:
    """One normalized quantitative assertion extracted from a normative claim."""

    raw: str
    value: int | float
    unit: str


def extract_quantities(text: str) -> list[ExtractedQuantity]:
    """Extract normalized quantitative values (durations, byte sizes, percentages) from *text*."""
    out: list[ExtractedQuantity] = []
    seen: set[tuple[str, float]] = set()

    for m in _TIME_QTY_RE.finditer(text):
        num_s = m.group(1).replace("_", "")
        unit_s = m.group(2).lower()
        mult = _TIME_UNIT_SECONDS.get(unit_s)
        if mult is None:
            continue
        val_f = float(num_s) * mult
        val: int | float = int(val_f) if val_f.is_integer() else val_f
        key = ("seconds", float(val))
        if key not in seen:
            seen.add(key)
            out.append(ExtractedQuantity(raw=m.group(0).strip(), value=val, unit="seconds"))

    for m in _SIZE_QTY_RE.finditer(text):
        num_s = m.group(1).replace("_", "")
        unit_s = m.group(2).lower()
        mult = _SIZE_UNIT_BYTES.get(unit_s)
        if mult is None:
            continue
        val_f = float(num_s) * mult
        val = int(val_f) if val_f.is_integer() else val_f
        key = ("bytes", float(val))
        if key not in seen:
            seen.add(key)
            out.append(ExtractedQuantity(raw=m.group(0).strip(), value=val, unit="bytes"))

    for m in _PCT_QTY_RE.finditer(text):
        num_s = m.group(1).replace("_", "")
        unit_s = m.group(2).lower()
        val_f = float(num_s) * (100.0 if unit_s in ("%", "percent") else 1.0)
        val = int(val_f) if val_f.is_integer() else val_f
        key = ("bps", float(val))
        if key not in seen:
            seen.add(key)
            out.append(ExtractedQuantity(raw=m.group(0).strip(), value=val, unit="bps"))

    return out


# ── Code Symbol & Constant Extraction ────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class CodeTarget:
    """One code symbol or constant candidate eligible for spec-claim crosswalk."""

    symbol_id: str
    name: str
    qualified_name: str
    kind: str
    substrate: str
    file: str
    line: int
    signature: str
    raw_expression: str = ""
    numeric_value: int | float | None = None
    unit: str = ""


def _extract_constant_from_line(line_text: str) -> tuple[str, str] | None:
    for pat in _CONST_LINE_PATTERNS:
        m = pat.match(line_text)
        if m:
            return m.group(1), m.group(2).strip()
    return None


def _collect_code_targets(
    bundle: FactBundle,
    *,
    repo: Path | None = None,
    symbol_filter: str = "",
) -> list[CodeTarget]:
    """Collect symbols from ``basanos.facts-v1`` plus any module-level constants in *repo*."""
    targets: list[CodeTarget] = []
    seen_keys: set[tuple[str, int, str]] = set()
    file_cache: dict[str, list[str]] = {}

    def _file_lines(rel_path: str) -> list[str]:
        if rel_path in file_cache:
            return file_cache[rel_path]
        if repo is None or not rel_path:
            file_cache[rel_path] = []
            return []
        p = Path(repo) / rel_path
        if not p.is_file():
            file_cache[rel_path] = []
            return []
        try:
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            lines = []
        file_cache[rel_path] = lines
        return lines

    # 1. Inspect symbols already in basanos.facts-v1
    for sym in bundle.rows("symbols"):
        name = str(sym.get("name") or "")
        qname = str(sym.get("qualified_name") or name)
        rel = str(sym.get("file") or "")
        line_start = int(sym.get("line_start") or 0)
        sig = str(sym.get("signature") or "")
        if symbol_filter and symbol_filter not in (sym["symbol_id"], name, qname):
            if not qname.endswith(f".{symbol_filter}") and not qname.endswith(f"::{symbol_filter}"):
                continue

        raw_expr = ""
        num_val: int | float | None = None
        unit = ""
        # Check signature first, then source line
        cand_line = sig
        parsed = _extract_constant_from_line(cand_line) if "=" in cand_line or "#define" in cand_line else None
        if parsed is None and line_start > 0:
            lines = _file_lines(rel)
            if 1 <= line_start <= len(lines):
                parsed = _extract_constant_from_line(lines[line_start - 1])
                if parsed is not None:
                    cand_line = lines[line_start - 1].strip()
        if parsed is not None:
            raw_expr = parsed[1]
            num_val, unit = safe_eval_numeric_expr(raw_expr)

        key = (rel, line_start, name)
        seen_keys.add(key)
        targets.append(CodeTarget(
            symbol_id=str(sym["symbol_id"]),
            name=name,
            qualified_name=qname,
            kind=str(sym.get("kind") or "symbol"),
            substrate=str(sym.get("substrate") or ""),
            file=rel,
            line=line_start,
            signature=cand_line or sig,
            raw_expression=raw_expr,
            numeric_value=num_val,
            unit=unit,
        ))

    # 2. Scan repo source files for top-level constant symbols not yet in `symbols`
    if repo is not None and Path(repo).is_dir():
        repo_path = Path(repo)
        for path in sorted(repo_path.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in _CODE_EXTENSIONS:
                continue
            rel_parts = path.relative_to(repo_path).parts
            if any(part in _SKIP_DIRS for part in rel_parts[:-1]):
                continue
            rel = path.relative_to(repo_path).as_posix()
            lines = _file_lines(rel)
            for idx, line_text in enumerate(lines, start=1):
                parsed = _extract_constant_from_line(line_text)
                if parsed is None:
                    continue
                cname, rhs = parsed
                if symbol_filter and symbol_filter != cname and not symbol_filter.endswith(f"::{cname}"):
                    continue
                key = (rel, idx, cname)
                if key in seen_keys:
                    continue
                num_val, unit = safe_eval_numeric_expr(rhs)
                if num_val is None:
                    continue
                seen_keys.add(key)
                targets.append(CodeTarget(
                    symbol_id=f"const:{rel}:{cname}",
                    name=cname,
                    qualified_name=f"{rel}::{cname}",
                    kind="constant",
                    substrate=_infer_substrate_from_suffix(path.suffix.lower()),
                    file=rel,
                    line=idx,
                    signature=line_text.strip(),
                    raw_expression=rhs,
                    numeric_value=num_val,
                    unit=unit,
                ))

    return targets


def _infer_substrate_from_suffix(suffix: str) -> str:
    if suffix in (".sol", ".vy"):
        return "evm_protocol"
    if suffix in (".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".go"):
        return "systems_native"
    return "app_service"


# ── Crosswalk Matching & Verification ────────────────────────────────────────


def _verify_inv01_span(span: Inv01Span, repo: Path | None) -> bool:
    """Verify exact ``INV-01`` SHA-256 character span integrity."""
    if repo is not None:
        doc_file = Path(repo) / span.doc_path
        if doc_file.is_file():
            try:
                source_text = doc_file.read_text(encoding="utf-8")
            except OSError:
                return False
            return AirgapKnowledgeBase.verify_span(span, source_text)
    digest = hashlib.sha256(span.text.encode("utf-8")).hexdigest()
    return digest == span.span_sha256


def _is_time_related(target: CodeTarget, span_tokens: set[str]) -> bool:
    low = (target.name + " " + target.qualified_name + " " + target.signature).lower()
    if any(hint in low for hint in _TIME_DOMAIN_HINTS):
        return True
    return any(any(hint in tok for hint in _TIME_DOMAIN_HINTS) for tok in span_tokens)


def spec_claim_crosswalk(
    bundle: FactBundle,
    kb: AirgapKnowledgeBase,
    *,
    repo: Path | None = None,
    symbol: str = "",
    query: str = "",
    verify_spans: bool = True,
    max_links: int = 50,
) -> dict[str, Any]:
    """Crosswalk ``p1`` ``basanos.facts-v1`` symbols against ``engagement_airgap`` Noesis KB claims.

    Joins normative clauses carrying ``INV-01`` SHA-256 character spans against
    code symbols and constant expressions, flagging quantitative mismatches
    (e.g. spec ``72h`` = ``259200`` vs code ``86400 * 7`` = ``604800``).
    """
    spans: Sequence[Inv01Span] = kb.query_claims(query, limit=max_links) if query else kb.list_spans()
    targets = _collect_code_targets(bundle, repo=repo, symbol_filter=symbol)

    span_meta: list[tuple[Inv01Span, bool, set[str], list[ExtractedQuantity], bool]] = []
    for span in spans:
        verified = _verify_inv01_span(span, repo) if verify_spans else True
        tokens = _tokenize_identifier(span.text)
        quantities = extract_quantities(span.text)
        normative = bool(quantities or _NORM_KEYWORD_RE.search(span.text))
        span_meta.append((span, verified, tokens, quantities, normative))

    links: list[dict[str, Any]] = []
    for target in targets:
        t_tokens = _tokenize_identifier(f"{target.name} {target.qualified_name} {target.signature}")
        if not t_tokens:
            continue
        for span, verified, s_tokens, quantities, normative in span_meta:
            if not normative:
                continue
            overlap = sorted(t_tokens & s_tokens)
            # Require meaningful lexical overlap (or explicit symbol + time/quantity alignment)
            if not overlap:
                continue
            score = len(overlap) / max(1, min(len(t_tokens), len(s_tokens)))
            if len(overlap) == 1 and not quantities and score < 0.35:
                continue

            status = "linked"
            mismatch = False
            spec_value: int | float | None = None
            code_value: int | float | None = target.numeric_value
            unit = target.unit
            raw_spec_qty = ""
            delta: int | float | None = None

            if quantities and code_value is not None:
                # Prefer matching unit; otherwise align seconds for time-domain symbols
                chosen = quantities[0]
                if target.unit:
                    for q in quantities:
                        if q.unit == target.unit:
                            chosen = q
                            break
                spec_value = chosen.value
                raw_spec_qty = chosen.raw
                unit = chosen.unit
                units_compatible = (
                    target.unit == chosen.unit
                    or (not target.unit and chosen.unit == "seconds" and _is_time_related(target, s_tokens))
                    or (not target.unit and chosen.unit in ("bytes", "bps"))
                )
                if units_compatible:
                    if abs(float(code_value) - float(spec_value)) > 1e-9:
                        status = "quantitative_mismatch"
                        mismatch = True
                        diff = float(code_value) - float(spec_value)
                        delta = int(diff) if diff.is_integer() else round(diff, 6)
                    else:
                        status = "aligned"

            confidence = round(min(1.0, 0.4 + 0.15 * len(overlap) + (0.25 if quantities else 0.0)), 3)
            links.append({
                "symbolId": target.symbol_id,
                "symbolName": target.name,
                "qualifiedName": target.qualified_name,
                "symbolKind": target.kind,
                "substrate": target.substrate,
                "file": target.file,
                "line": target.line,
                "spanId": span.span_id,
                "docPath": span.doc_path,
                "docKind": span.doc_kind,
                "charStart": span.char_start,
                "charEnd": span.char_end,
                "lineStart": span.line_start,
                "lineEnd": span.line_end,
                "docSha256": span.doc_sha256,
                "spanSha256": span.span_sha256,
                "spanVerified": verified,
                "claimText": strip_control_chars(span.text),
                "specQuantityRaw": raw_spec_qty,
                "specValue": spec_value,
                "codeExpression": target.raw_expression,
                "codeValue": code_value,
                "unit": unit,
                "delta": delta,
                "status": status,
                "mismatch": mismatch,
                "matchedTerms": overlap,
                "confidence": confidence,
                "snippet": wrap_untrusted_code(
                    target.signature, source=f"{target.file}:{target.line}"
                ),
            })

    # Rank quantitative mismatches first, then highest confidence, deterministically
    links.sort(
        key=lambda item: (
            0 if item["mismatch"] else 1,
            -float(item["confidence"]),
            item["docPath"],
            int(item["charStart"]),
            item["file"],
            int(item["line"]),
        )
    )
    links = links[:max_links]
    mismatches = [item for item in links if item["mismatch"]]

    return {
        "tool": "spec_claim_crosswalk",
        "kbName": kb.kb_name,
        "custodyClass": kb.custody_class,
        "liveNetwork": kb.live_network,
        "totalSpansEvaluated": len(span_meta),
        "verifiedSpanCount": sum(1 for _, v, _, _, _ in span_meta if v),
        "totalLinks": len(links),
        "mismatchCount": len(mismatches),
        "links": links,
        "mismatches": mismatches,
    }


def crosswalk_to_spec_drift_findings(crosswalk: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert quantitative mismatches from :func:`spec_claim_crosswalk` into ``SpecDriftFinding`` dicts."""
    findings: list[dict[str, Any]] = []
    for idx, item in enumerate(crosswalk.get("mismatches") or [], start=1):
        unit = item.get("unit") or "units"
        findings.append({
            "id": f"SD-XW-{idx:03d}",
            "severity": "high",
            "category": "spec-code-quantitative-mismatch",
            "title": (
                f"Spec-code quantitative mismatch on {item['symbolName']}: "
                f"spec={item['specValue']} {unit} vs code={item['codeValue']} {unit}"
            ),
            "description": (
                f"Normative spec {item['docPath']} chars [{item['charStart']}:{item['charEnd']}] "
                f"(sha256={item['spanSha256'][:16]}..., verified={item['spanVerified']}) specifies "
                f"{item['specQuantityRaw'] or item['specValue']} ({item['specValue']} {unit}), "
                f"while {item['file']}:{item['line']} sets {item['symbolName']} = "
                f"{item['codeExpression']} ({item['codeValue']} {unit})."
            ),
            "docPath": item["docPath"],
            "charStart": item["charStart"],
            "charEnd": item["charEnd"],
            "spanSha256": item["spanSha256"],
            "spanVerified": item["spanVerified"],
            "file": item["file"],
            "line": item["line"],
            "symbolId": item["symbolId"],
            "specValue": item["specValue"],
            "codeValue": item["codeValue"],
            "unit": unit,
        })
    return findings


def crosswalk_for_spec_reconstruction(
    repo: Path,
    output_dir: Path,
    *,
    bundle: FactBundle | None = None,
    kb: AirgapKnowledgeBase | None = None,
) -> dict[str, Any]:
    """Hook used by ``p2`` ``spec-reconstruction`` to run ``spec_claim_crosswalk`` automatically."""
    from audit_core.substrates import default_registry

    resolved_bundle = bundle
    if resolved_bundle is None:
        facts_dir = Path(output_dir) / "p1_fingerprinting" / "facts"
        if facts_dir.is_dir():
            resolved_bundle = FactBundle.load_parquet(facts_dir)
        else:
            resolved_bundle = default_registry().extract_all_facts(Path(repo))

    resolved_kb = kb
    if resolved_kb is None:
        p0_dir = Path(output_dir) / "p0_scoping"
        candidates = sorted(p0_dir.glob("kb_audit_*.duckdb")) if p0_dir.is_dir() else []
        if not candidates:
            return {
                "tool": "spec_claim_crosswalk",
                "skippedReason": "no engagement_airgap KB found under p0_scoping",
                "totalLinks": 0,
                "mismatchCount": 0,
                "links": [],
                "mismatches": [],
                "specDriftFindings": [],
            }
        db_path = candidates[0]
        eng_id = db_path.stem.removeprefix("kb_audit_")
        resolved_kb = AirgapKnowledgeBase(engagement_id=eng_id, db_path=db_path)

    result = spec_claim_crosswalk(resolved_bundle, resolved_kb, repo=Path(repo))
    result["specDriftFindings"] = crosswalk_to_spec_drift_findings(result)
    return result
