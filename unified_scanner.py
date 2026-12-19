#!/usr/bin/env python3
"""
Unified Web Vulnerability Scanner / Report Aggregator
For authorized penetration testing and education only.

  scan   : run installed scanners against a target, then build the unified report
  ingest : build the unified report from scanner output files you already have
"""
import argparse
import sys
from pathlib import Path

from vulnagg.parsers import PARSERS
from vulnagg.runners import RUNNERS
from vulnagg.normalize import merge
from vulnagg import report

BANNER = "[!] Only scan systems you own or have WRITTEN permission to test. Unauthorized scanning is illegal."


def build_report(files, outdir, target):
    raw = []
    for tool, path in files.items():
        try:
            found = PARSERS[tool](path)
            print(f"[+] {tool:7s} {len(found):4d} raw results  <- {path}")
            raw += found
        except Exception as exc:  # one bad report must not kill the run
            print(f"[!] could not parse {tool} report {path}: {exc}")
    merged = merge(raw)
    meta = {"target": target, "sources": sorted(files), "raw_count": len(raw)}
    outdir.mkdir(parents=True, exist_ok=True)
    report.write_html(merged, outdir / "report.html", meta)
    report.write_json(merged, outdir / "report.json", meta)
    report.write_csv(merged, outdir / "report.csv")
    print(f"\n[+] {len(raw)} raw -> {len(merged)} unique findings  {report.summary(merged)}")
    print(f"[+] Reports written to {outdir}/ (report.html, report.json, report.csv)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="run scanners then report")
    s.add_argument("-t", "--target", required=True, help="e.g. http://testphp.vulnweb.com")
    s.add_argument("--tools", default="zap,nikto,nmap,nuclei", help="comma list (default: all)")
    s.add_argument("--timeout", type=int, default=1800, help="per-tool timeout, seconds")
    s.add_argument("-o", "--output", default="output")
    s.add_argument("--authorized", action="store_true",
                   help="confirm you have written permission to test the target")

    i = sub.add_parser("ingest", help="report from existing scanner output")
    for t in PARSERS:
        i.add_argument(f"--{t}", help=f"{t} output file")
    i.add_argument("--target", default="n/a")
    i.add_argument("-o", "--output", default="output")

    a = ap.parse_args()
    print(BANNER)
    out = Path(a.output)

    if a.cmd == "scan":
        if not a.authorized:
            sys.exit("[x] Refusing to scan: re-run with --authorized to confirm you have permission.")
        out.mkdir(parents=True, exist_ok=True)
        files = {}
        for tool in [t.strip() for t in a.tools.split(",") if t.strip()]:
            if tool not in RUNNERS:
                print(f"[!] unknown tool '{tool}'"); continue
            p = RUNNERS[tool](a.target, out, a.timeout)
            if p:
                files[tool] = p
        if not files:
            sys.exit("[x] No scanner produced output.")
        build_report(files, out, a.target)
    else:
        files = {t: getattr(a, t) for t in PARSERS if getattr(a, t)}
        if not files:
            sys.exit("[x] Provide at least one of --zap/--nikto/--nmap/--nuclei")
        build_report(files, out, a.target)


if __name__ == "__main__":
    main()
