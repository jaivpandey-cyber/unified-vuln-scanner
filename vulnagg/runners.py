"""Run the external scanners. Each returns the path of the report file it produced."""
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse


def _run(cmd, timeout):
    print(f"[*] {' '.join(cmd)}")
    try:
        subprocess.run(cmd, timeout=timeout, check=False)
    except FileNotFoundError:
        print(f"[!] {cmd[0]} not installed - skipping")
        return False
    except subprocess.TimeoutExpired:
        print(f"[!] {cmd[0]} timed out after {timeout}s (partial output may exist)")
    return True


def run_nikto(target, out, timeout):
    f = out / "nikto.json"
    return f if _run(["nikto", "-h", target, "-Format", "json", "-output", str(f)], timeout) and f.exists() else None


def run_nmap(target, out, timeout):
    host = urlparse(target).hostname or target
    f = out / "nmap.xml"
    return f if _run(["nmap", "-sV", "--script", "vuln,vulners", "-oX", str(f), host], timeout) and f.exists() else None


def run_nuclei(target, out, timeout):
    f = out / "nuclei.jsonl"
    return f if _run(["nuclei", "-u", target, "-jsonl", "-o", str(f)], timeout) and f.exists() else None


def run_zap(target, out, timeout):
    f = out / "zap.json"
    if shutil.which("zap-baseline.py"):
        cmd = ["zap-baseline.py", "-t", target, "-J", str(f)]
    else:  # fall back to the official docker image
        cmd = ["docker", "run", "--rm", "-v", f"{out.resolve()}:/zap/wrk:rw", "-t",
               "ghcr.io/zaproxy/zaproxy:stable", "zap-baseline.py", "-t", target, "-J", "zap.json"]
    return f if _run(cmd, timeout) and f.exists() else None


RUNNERS = {"zap": run_zap, "nikto": run_nikto, "nmap": run_nmap, "nuclei": run_nuclei}
