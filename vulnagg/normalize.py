"""Merge + de-duplicate findings from multiple tools."""
import re
from urllib.parse import urlparse
from .models import SEV_RANK


def _loc_key(url: str) -> str:
    p = urlparse(url if "://" in url else "//" + url)
    return f"{p.hostname or url}{p.path.rstrip('/')}".lower()


def _title_key(f) -> str:
    # Same CWE on the same location is treated as the same issue across tools
    return f.cwe or re.sub(r"[^a-z0-9]+", " ", f.title.lower()).strip()


def merge(findings):
    """Group by (issue, location). Keep worst severity, union of tools, longest text."""
    groups = {}
    for f in findings:
        key = (_title_key(f), _loc_key(f.url))
        g = groups.get(key)
        if g is None:
            groups[key] = f
            continue
        g.tools |= f.tools
        g.instances += 1
        if SEV_RANK[f.severity] < SEV_RANK[g.severity]:
            g.severity = f.severity
        for attr in ("description", "solution", "evidence", "reference", "cwe"):
            if len(getattr(f, attr)) > len(getattr(g, attr)):
                setattr(g, attr, getattr(f, attr))
    out = list(groups.values())
    # worst first, then corroborated-by-more-tools first
    out.sort(key=lambda f: (SEV_RANK[f.severity], -len(f.tools), f.title))
    return out
