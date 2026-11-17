"""A present-but-``null`` top-level field must not crash a renderer. (#2688)

``validate._compatible`` treats a ``null`` actual as "a field left unset", yet
around twenty renderers read ``d.get(key, default)`` and then did ``len()``,
``.upper()``, ``:,.0f`` or iteration on the ``None`` that a present key returns.
One hand-edited field failed the whole render. ``render`` now drops top-level
nulls before dispatch, so every field is exercised here, one at a time and all
together, for every artefact that has both a model and a renderer.
"""

from __future__ import annotations

import pytest

from audit_core.artifact_io import blank_exemplar
from audit_core.render import _RENDERERS, render
from tests.test_init import _TEMPLATE_MODEL_MAP

_CASES = sorted(
    (name, cls)
    for (_phase, name), cls in _TEMPLATE_MODEL_MAP.items()
    if name in _RENDERERS
)


@pytest.mark.parametrize(
    "name,model_cls", [pytest.param(n, c, id=n) for n, c in _CASES])
def test_every_top_level_field_may_be_null(name: str, model_cls: type) -> None:
    exemplar = blank_exemplar(model_cls)
    for key in exemplar:
        data = {**exemplar, key: None}
        assert isinstance(render(name, data), str), (name, key)
    assert isinstance(render(name, dict.fromkeys(exemplar)), str), name


def test_null_and_absent_render_identically() -> None:
    """Dropping the key, not defaulting it, is the contract: same output."""
    exemplar = blank_exemplar(_CASES[0][1])
    key = next(iter(exemplar))
    absent = {k: v for k, v in exemplar.items() if k != key}
    assert render(_CASES[0][0], {**exemplar, key: None}) == render(
        _CASES[0][0], absent)
