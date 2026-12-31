from dataclasses import dataclass, asdict
from typing import Any, Dict, Optional


SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass
class Finding:
    rule_id: str
    severity: str
    tool: str
    title: str
    evidence: str
    remediation: str
    source: Optional[str] = None
    line: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

