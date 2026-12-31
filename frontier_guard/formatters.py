import json
from collections import Counter
from typing import Any, Dict, Iterable, List

from .model import Finding


_WEIGHTS = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}


def risk_score(findings: Iterable[Finding]) -> int:
    total = sum(_WEIGHTS.get(f.severity, 0) for f in findings)
    return min(100, total)


def summary(findings: List[Finding]) -> str:
    counts = Counter(f.severity for f in findings)
    return ", ".join(f"{counts.get(level, 0)} {level}" for level in ("critical", "high", "medium", "low"))


def human(findings: List[Finding]) -> str:
    if not findings:
        return "No findings. Manifest passed the static checks."
    chunks: List[str] = []
    for f in findings:
        chunks.append(
            f"{f.severity.upper()} {f.rule_id}  {f.tool}\n"
            f"  {f.title}.\n"
            f"  Evidence: {f.evidence}\n"
            f"  Fix: {f.remediation}"
        )
    return "\n\n".join(chunks) + f"\n\nSummary: {summary(findings)} | risk score {risk_score(findings)}/100"


def json_output(findings: List[Finding]) -> str:
    return json.dumps({"risk_score": risk_score(findings), "findings": [f.to_dict() for f in findings]}, indent=2, ensure_ascii=False)


def sarif(findings: List[Finding]) -> str:
    results: List[Dict[str, Any]] = []
    rules: Dict[str, Dict[str, str]] = {}
    for f in findings:
        rules.setdefault(f.rule_id, {"id": f.rule_id, "name": f.title, "shortDescription": {"text": f.title}})
        result: Dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}.get(f.severity, "warning"),
            "message": {"text": f"{f.evidence}. Fix: {f.remediation}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.source or "manifest"}}}],
        }
        results.append(result)
    payload = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{"tool": {"driver": {"name": "Frontier Agent Guard", "rules": list(rules.values())}}, "results": results}]}
    return json.dumps(payload, indent=2, ensure_ascii=False)

