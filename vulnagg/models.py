"""Common finding model that every scanner's output is normalized into."""
from dataclasses import dataclass, field
from typing import List, Set

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}  # lower = worse


def normalize_severity(value) -> str:
    """Map any tool's severity label/number to Critical/High/Medium/Low/Info."""
    v = str(value).strip().lower()
    table = {
        "critical": "Critical", "high": "High", "medium": "Medium", "moderate": "Medium",
        "low": "Low", "info": "Info", "informational": "Info", "unknown": "Info", "none": "Info",
        "3": "High", "2": "Medium", "1": "Low", "0": "Info",  # ZAP riskcode
    }
    return table.get(v, "Info")


@dataclass
class Finding:
    tool: str
    title: str
    severity: str
    url: str = ""
    description: str = ""
    solution: str = ""
    cwe: str = ""
    evidence: str = ""
    reference: str = ""
    tools: Set[str] = field(default_factory=set)   # filled during merge
    instances: int = 1

    def __post_init__(self):
        self.tools = self.tools or {self.tool}
