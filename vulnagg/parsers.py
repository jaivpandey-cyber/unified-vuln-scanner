"""Parsers: one function per scanner, each returns a list[Finding]."""
import json
import re
import xml.etree.ElementTree as ET
from .models import Finding, normalize_severity

_TAG = re.compile(r"<[^>]+>")


def _clean(text) -> str:
    return re.sub(r"\s+", " ", _TAG.sub(" ", str(text or ""))).strip()


# ---------------------------------------------------------------- OWASP ZAP
def parse_zap(path):
    """ZAP JSON report (zap-baseline.py -J / zap-full-scan.py -J / traditional-json)."""
    data = json.load(open(path, encoding="utf-8"))
    findings = []
    for site in data.get("site", []):
        for a in site.get("alerts", []):
            cwe = str(a.get("cweid", "")).strip()
            cwe = f"CWE-{cwe}" if cwe and cwe not in ("-1", "0") else ""
            insts = a.get("instances", []) or [{}]
            for i in insts:
                findings.append(Finding(
                    tool="ZAP",
                    title=_clean(a.get("name") or a.get("alert")),
                    severity=normalize_severity(a.get("riskcode", 0)),
                    url=i.get("uri", site.get("@name", "")),
                    description=_clean(a.get("desc")),
                    solution=_clean(a.get("solution")),
                    cwe=cwe,
                    evidence=_clean(i.get("evidence") or i.get("param")),
                    reference=_clean(a.get("reference")),
                ))
    return findings


# -------------------------------------------------------------------- Nikto
_NIKTO_MED = ("xss", "cross-site", "injection", "directory indexing", "directory listing",
              "default file", "backup", "admin", "phpinfo", "outdated", "remote file", "traversal")
_NIKTO_LOW = ("header", "cookie", "etag", "clickjacking", "x-content-type", "allowed http methods")


def _nikto_severity(msg: str) -> str:
    m = msg.lower()
    if any(k in m for k in _NIKTO_MED):
        return "Medium"
    if any(k in m for k in _NIKTO_LOW):
        return "Low"
    return "Info"


def parse_nikto(path):
    """Nikto JSON (-Format json). Nikto has no severity, so a keyword heuristic is applied."""
    data = json.load(open(path, encoding="utf-8"))
    hosts = data if isinstance(data, list) else [data]
    findings = []
    for h in hosts:
        base = f"{h.get('host', '')}:{h.get('port', '')}".strip(":")
        for v in h.get("vulnerabilities", []):
            msg = _clean(v.get("msg"))
            findings.append(Finding(
                tool="Nikto",
                title=msg[:120],
                severity=_nikto_severity(msg),
                url=(base + v.get("url", "")) if base else v.get("url", ""),
                description=msg,
                evidence=f"{v.get('method', '')} {v.get('url', '')}".strip(),
                reference=str(v.get("references") or ""),
            ))
    return findings


# --------------------------------------------------------------------- Nmap
def _cvss_to_sev(score: float) -> str:
    return ("Critical" if score >= 9 else "High" if score >= 7 else
            "Medium" if score >= 4 else "Low" if score > 0 else "Info")


def parse_nmap(path):
    """Nmap XML (-oX). Open ports -> Info; NSE 'VULNERABLE' / vulners CVEs -> real findings."""
    root = ET.parse(path).getroot()
    findings = []
    for host in root.findall("host"):
        addr = host.find("address").get("addr") if host.find("address") is not None else "?"
        for port in host.findall("./ports/port"):
            if port.find("state") is None or port.find("state").get("state") != "open":
                continue
            svc = port.find("service")
            svc_s = " ".join(filter(None, [svc.get("name"), svc.get("product"), svc.get("version")])) if svc is not None else ""
            loc = f"{addr}:{port.get('portid')}/{port.get('protocol')}"
            findings.append(Finding("Nmap", f"Open port {port.get('portid')} ({svc_s or 'unknown'})",
                                    "Info", loc, f"Service detected: {svc_s}"))
            for sc in port.findall("script"):
                out = sc.get("output", "")
                if sc.get("id") == "vulners" or "CVE-" in out:
                    for cve, score in re.findall(r"(CVE-\d{4}-\d+)\s+(\d+\.\d+)", out):
                        findings.append(Finding("Nmap", f"{cve} in {svc_s}", _cvss_to_sev(float(score)),
                                                loc, f"CVSS {score} reported by NSE script {sc.get('id')}",
                                                reference=f"https://nvd.nist.gov/vuln/detail/{cve}"))
                elif "VULNERABLE" in out.upper():
                    findings.append(Finding("Nmap", f"NSE: {sc.get('id')}", "High", loc,
                                            _clean(out)[:400], evidence=sc.get("id", "")))
    return findings


# ------------------------------------------------------------------- Nuclei
def parse_nuclei(path):
    """Nuclei JSONL (-jsonl)."""
    findings = []
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        r = json.loads(line)
        info = r.get("info", {})
        cwe = (info.get("classification") or {}).get("cwe-id") or []
        cwe = cwe[0].upper() if cwe else ""
        refs = info.get("reference") or []
        findings.append(Finding(
            tool="Nuclei",
            title=info.get("name", r.get("template-id", "")),
            severity=normalize_severity(info.get("severity", "info")),
            url=r.get("matched-at") or r.get("host", ""),
            description=_clean(info.get("description")),
            solution=_clean(info.get("remediation")),
            cwe=cwe,
            evidence=", ".join(r.get("extracted-results", []) or []),
            reference=", ".join(refs) if isinstance(refs, list) else str(refs),
        ))
    return findings


PARSERS = {"zap": parse_zap, "nikto": parse_nikto, "nmap": parse_nmap, "nuclei": parse_nuclei}
