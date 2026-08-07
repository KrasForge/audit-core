"""Phase 1 - the one merge for ``visualizations.json``. (#3504)

Five producers write this artefact - 1.7.1 ``source_level_arch_viz``, 1.7.2
``storage_layout_viz``, 1.7.3 ``bytecode_arch_viz``, ``storage_slot_map`` and
3.1.4 ``viz_arch_extraction`` - and each rewrote the whole file. Three of them
carried the other fields forward from a HAND-MAINTAINED list of field names, and
two entries were missing from two of those lists, so on one target::

    after storage_layout_viz    storageMaps 6   storageSlotMap 6 keys
    after storage_slot_map      storageMaps 0   storageSlotMap 6 keys
    after bytecode_arch_viz     storageMaps 0   storageSlotMap 0 keys

`storage_layout_viz` had resolved six real storage maps. `storage_slot_map` reset
the count it had just written, and `bytecode_arch_viz` - which on a source-only
target has nothing to contribute at all, and correctly self-reports that - zeroed
both. Getting the content back meant re-running `storage_layout_viz` last, which
makes the correct content of the artefact a function of tool ordering rather than
of the target.

Three things make that worse than a lost diagram:

- The loss is **silent**. A zeroed field is indistinguishable from "this target
  has no storage maps": no `skippedReason`, no `coverageLimitation`, no warning.
- A tool with *nothing to say* destroyed the output of a tool that had
  something to say. Writing zero is never a valid way to express "not
  applicable".
- It defeats phase reconciliation. The checklist shows `storage_layout_viz` as
  run, and it was - but its result is gone.

So: one merge, derived from the dataclass rather than from a list someone has to
remember to extend, and a per-key provenance stamp so a clobber is visible in
the artefact instead of having to be reconstructed by re-running tools in a
different order.
"""

from __future__ import annotations

import dataclasses

from audit_core.models import (
    CfgEntry,
    DecompilationEntry,
    DfgEntry,
    StorageMapEntry,
    VisualizationEntry,
    Visualizations,
)

__all__ = ["merge_visualizations", "VIZ_ENTRY_TYPES"]

#: Every ``Visualizations`` list field and the entry dataclass it holds, so a
#: field carried forward from a previously written ``visualizations.json`` is
#: re-hydrated into the same model type this run produces.
VIZ_ENTRY_TYPES: dict[str, type] = {
    "callGraphs": VisualizationEntry,
    "inheritanceGraphs": VisualizationEntry,
    "sequenceDiagrams": VisualizationEntry,
    "flattenedFiles": VisualizationEntry,
    "storageMaps": StorageMapEntry,
    "cfgs": CfgEntry,
    "dfgs": DfgEntry,
    "decompilations": DecompilationEntry,
}

#: Fields that are bookkeeping about the merge, not content it merges.
_META_FIELDS = frozenset({"notes", "writtenBy"})


def _coerce_viz_entries(raw: list, entry_type: type) -> list:
    """Re-hydrate serialized entries into *entry_type*, keeping unknown shapes.

    A dict carrying keys the model does not declare (an older or newer artefact
    schema) is passed through verbatim rather than raising — ``to_dict`` handles
    plain dicts, and dropping the entry would lose a real artefact.
    """
    out: list = []
    for e in raw:
        if not isinstance(e, dict):
            out.append(e)
            continue
        try:
            out.append(entry_type(**e))
        except TypeError:
            out.append(e)
    return out


def merge_visualizations(
    existing: dict | None,
    produced: Visualizations,
    *,
    producer: str = "",
) -> Visualizations:
    """Carry forward every ``visualizations.json`` field *produced* left empty.

    A field this run actually populated wins; a field it left empty falls back
    to whatever the previous artefact recorded — "produced nothing" must never
    read as "there is nothing", which is the same "empty != clean" rule the rest
    of the pipeline follows.

    The field set comes from :class:`Visualizations` itself, so a new field is
    preserved the day it is declared. The three hand-maintained lists this
    replaced each omitted a different pair of fields, which is exactly the
    failure a derived list cannot have. (#3504)

    *producer* stamps ``writtenBy[field]``, so the artefact records which tool
    last owned each key and a clobber is legible without re-running anything.
    """
    existing = existing or {}
    prior_provenance = existing.get("writtenBy")
    provenance: dict[str, str] = (
        dict(prior_provenance) if isinstance(prior_provenance, dict) else {}
    )
    for f in dataclasses.fields(Visualizations):
        if f.name in _META_FIELDS:
            continue
        if getattr(produced, f.name, None):
            if producer:
                provenance[f.name] = producer
            continue
        prior = existing.get(f.name)
        if not prior:
            continue
        entry_type = VIZ_ENTRY_TYPES.get(f.name)
        if entry_type is None:      # a plain dict/str field (storageSlotMap)
            setattr(produced, f.name, prior)
        elif isinstance(prior, list):
            setattr(produced, f.name, _coerce_viz_entries(prior, entry_type))
    if not produced.notes and existing.get("notes"):
        produced.notes = existing["notes"]
    produced.writtenBy = provenance
    return produced
