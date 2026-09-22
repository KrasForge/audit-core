"""Read-only, cross-phase explanations of finding identity and evidence freshness."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from audit_core.artifact_provenance import load_receipts, stale_receipts
from audit_core.lineage import finding_journey, lineage_anomalies
from audit_core.phase_inputs import PHASE_DIRS

_KEYS = ('id', 'findingId', 'sourceId', 'candidateId')


def record_ids(record: dict) -> set[str]:
    return {str(record[k]).strip() for k in _KEYS
            if isinstance(record.get(k), str) and record[k].strip()}


def records_in(data: object, pointer: str = '') -> list[tuple[str, dict]]:
    """Find identity-bearing records, retaining an exact JSON pointer. Pure."""
    rows = []
    if isinstance(data, dict):
        if record_ids(data):
            rows.append((pointer, data))
        for key, value in data.items():
            escaped = str(key).replace('~', '~0').replace('/', '~1')
            rows.extend(records_in(value, f'{pointer}/{escaped}'))
    elif isinstance(data, list):
        for i, value in enumerate(data):
            rows.extend(records_in(value, f'{pointer}/{i}'))
    return rows


def explain_records(finding_id: str, documents: dict[str, dict], receipts: dict,
                    stale: dict[str, str]) -> dict:
    """Join explicit identities and report ambiguity instead of choosing a winner."""
    rows = [(path, pointer, row) for path, doc in documents.items()
            for pointer, row in records_in(doc)]
    aliases = {finding_id}
    selected: list[tuple[str, str, dict]] = []
    while True:
        matched = [(p, ptr, r) for p, ptr, r in rows if record_ids(r) & aliases]
        expanded = aliases | {i for _, _, r in matched for i in record_ids(r)}
        selected = matched
        if expanded == aliases:
            break
        aliases = expanded
    issues: list[dict] = []
    evidence = []
    bindings: dict[str, set[str]] = {}
    for path, pointer, row in selected:
        src = row.get('sourceId') or row.get('findingId')
        if isinstance(row.get('id'), str) and isinstance(src, str) and src and row['id'] != src:
            bindings.setdefault(str(row['id']), set()).add(str(src))
        receipt = receipts.get(path)
        freshness = 'stale' if path in stale else 'recorded' if receipt else 'unverified'
        evidence.append({'artifact': path, 'pointer': pointer, 'record': row,
                         'freshness': freshness, 'freshnessReason': stale.get(path, ''),
                         'receipt': receipt, 'journey': finding_journey(row)})
        for key in ('status', 'pocResult', 'regressionResult'):
            if isinstance(row.get(key), str) and row[key] in {'unverified', 'not-runnable', 'not-run', 'undetermined', 'unknown', 'skipped', 'error'}:
                issues.append({'kind': 'unverified-evidence', 'artifact': path,
                               'pointer': pointer, 'field': key, 'value': row[key]})
        if isinstance(row.get('poc'), dict) and row['poc'] and not any(
            row['poc'].get(k) for k in ('result', 'status', 'validated', 'transactionHash')
        ) and not row.get('pocResult'):
            issues.append({'kind': 'unverified-poc', 'artifact': path, 'pointer': pointer,
                           'reason': 'PoC metadata exists without an execution outcome'})
        if freshness != 'recorded':
            issues.append({'kind': freshness, 'artifact': path,
                           'reason': stale.get(path, 'no input receipt is available')})
    for alias, sources in bindings.items():
        if len(sources) > 1:
            issues.append({'kind': 'identity-conflict', 'id': alias, 'sourceIds': sorted(sources)})
    issues.extend({'kind': 'lineage-anomaly', 'detail': issue}
                  for issue in lineage_anomalies([r for _, _, r in selected]))
    if not selected:
        issues.append({'kind': 'missing-finding', 'id': finding_id})
    if selected and not any(r.get('poc') or r.get('pocResult') or r.get('execution') or r.get('before')
                            for _, _, r in selected):
        issues.append({'kind': 'missing-poc', 'reason': 'no linked PoC record was found'})
    return {'schemaVersion': 1, 'findingId': finding_id, 'aliases': sorted(aliases),
            'status': 'not-found' if not selected else 'needs-review' if issues else 'recorded',
            'evidence': evidence, 'issues': issues,
            'notes': 'Recorded provenance is not proof that the finding is correct. Severity changes may be legitimate; consult the recorded rationale.'}


def explain_finding(output_dir: Path, finding_id: str) -> dict:
    """Load existing phase artifacts; never mutate the audit run."""
    if not finding_id.strip():
        raise ValueError('finding_id must not be empty')
    output_dir = output_dir.resolve()
    documents = {}
    read_issues = []
    hashes = {}
    for phase in PHASE_DIRS:
        for path in sorted((output_dir / phase).rglob('*.json')):
            if path.is_symlink() or not path.resolve().is_relative_to(output_dir):
                continue
            rel = path.relative_to(output_dir).as_posix()
            try:
                raw = path.read_text()
                value = json.loads(raw)
                if not isinstance(value, dict):
                    raise ValueError('artifact must be an object')
                documents[rel] = value
                hashes[rel] = hashlib.sha256(raw.encode()).hexdigest()
            except (OSError, ValueError) as exc:
                read_issues.append({'kind': 'unreadable-artifact', 'artifact': rel, 'reason': str(exc)})
    try:
        receipts = load_receipts(output_dir)
    except (OSError, ValueError) as exc:
        receipts = {}
        read_issues.append({'kind': 'invalid-provenance', 'reason': str(exc)})
    result = explain_records(finding_id, documents, receipts, stale_receipts(output_dir))
    for row in result['evidence']:
        row['artifactSha256'] = hashes[row['artifact']]
    result['issues'].extend(read_issues)
    if read_issues and result['status'] != 'not-found':
        result['status'] = 'needs-review'
    return result
