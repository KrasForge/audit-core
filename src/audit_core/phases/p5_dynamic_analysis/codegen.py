"""Shared text helpers for the p5 harness generators.

Every generated Solidity file in this phase is built the same way: a
``textwrap.dedent``-ed template with blocks interpolated into it. That pattern
has one trap, and both the differential (#3301) and metamorphic (#3303, #3358,
#3359) generators fell into it: ``dedent`` computes the common prefix over the
*already interpolated* string, so a multi-line block whose lines are indented
less than the template kills the dedent for the whole file. The generated suite
still compiles, which is why it survived, and it comes out ragged enough that a
reader stops trusting it.

:func:`splice` fixes it by substituting after the dedent instead of before.

:func:`encode_call` fixes the phase's other interpolation trap. Every generator
here drives the target through ``address(t).call(abi.encodeWithSignature(...))``,
and each one hand-rolled the argument list as ``"{sig}", {args}`` — which emits a
dangling ``abi.encodeWithSignature("claim()", )`` the moment *args* is empty, and
solc rejects that with ``Error (6933): Expected primary expression`` for the
whole project, not just the generated file. A zero-argument entry point is
ordinary (``claim()``, ``unpause()``), so this was reachable from normal targets;
it shipped because the one copy that got it right (the differential's seed
prelude) was never the copy anyone read. (#3689)
"""

from __future__ import annotations

import textwrap


def encode_call(signature: str, args: str = "") -> str:
    """``abi.encodeWithSignature(...)`` for *signature*, with *args* or without.

    The trailing comma is the whole point: Solidity has no empty-argument
    placeholder, so a zero-parameter signature has to emit the one-argument form.
    """
    inner = f'"{signature}"'
    if args.strip():
        inner += f", {args}"
    return f"abi.encodeWithSignature({inner})"


def splice(template: str, token: str, block: str) -> str:
    """Substitute a multi-line *block* for *token*, keeping the indentation.

    *token* must sit alone on its line in *template* (e.g. ``__TESTS__``). The
    block's first line lands where the token was, and every later line is
    indented to match. An empty *block* removes the token's line entirely, so a
    generator does not have to special-case "nothing to splice here".
    """
    indent = ""
    for line in template.splitlines():
        if token in line:
            indent = line[: len(line) - len(line.lstrip())]
            break
    if not block:
        return template.replace(f"{indent}{token}\n", "")
    # Replace the token only, never the indent before it: the template already
    # positions the first line, and textwrap.indent supplies the rest.
    return template.replace(token, textwrap.indent(block, indent)[len(indent):])
