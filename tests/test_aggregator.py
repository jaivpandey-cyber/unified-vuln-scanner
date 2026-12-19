import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from vulnagg.parsers import PARSERS
from vulnagg.normalize import merge

S = pathlib.Path(__file__).resolve().parents[1] / "samples"
FILES = {"zap": "zap.json", "nikto": "nikto.json", "nmap": "nmap.xml", "nuclei": "nuclei.jsonl"}

def load():
    raw = []
    for t, f in FILES.items():
        raw += PARSERS[t](S / f)
    return raw

def test_all_parsers_return_findings():
    for t, f in FILES.items():
        assert PARSERS[t](S / f), t

def test_dedupe_merges_xss_across_tools():
    merged = merge(load())
    xss = [f for f in merged if f.cwe == "CWE-79"]
    assert len(xss) == 1 and xss[0].tools == {"ZAP", "Nuclei"} and xss[0].severity == "High"

def test_sorted_worst_first():
    merged = merge(load())
    order = ["Critical", "High", "Medium", "Low", "Info"]
    ranks = [order.index(f.severity) for f in merged]
    assert ranks == sorted(ranks)
