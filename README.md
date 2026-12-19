# Unified Web Vulnerability Scanner (Report Aggregator)

Course project: **Ethical Hacking & Penetration Testing**

Runs (or ingests output from) open-source scanners and merges everything into **one de-duplicated,
severity-ranked report** (HTML, JSON, CSV).

| Tool   | Purpose                         | Input format            |
|--------|---------------------------------|-------------------------|
| OWASP ZAP | Web app scanning (DAST)      | JSON (`-J`)             |
| Nikto  | Web server misconfig/known files| JSON (`-Format json`)   |
| Nmap   | Port/service + NSE vuln scripts | XML (`-oX`)             |
| Nuclei | Template-based CVE/misconfig    | JSONL (`-jsonl`)        |

## Architecture
```
 target ──► runners.py ──► raw reports ──► parsers.py ──► Finding objects
                                                              │
                                  normalize.py (merge/dedupe, worst severity wins)
                                                              │
                                         report.py ──► report.html / .json / .csv
```
* **Normalization** – every tool's severity (ZAP riskcode, Nuclei label, CVSS score, Nikto keyword heuristic) maps to Critical/High/Medium/Low/Info.
* **De-duplication** – findings with the same CWE (or normalized title) at the same host+path are merged; the report shows which tools agreed ("corroborated"), which raises confidence.
* **Extensible** – add a scanner by writing one `parse_x()` in `parsers.py` and registering it in `PARSERS`.

## Usage
No pip dependencies (Python 3.8+).

```bash
# 1. Try it right now with the bundled sample data
python unified_scanner.py ingest --zap samples/zap.json --nikto samples/nikto.json \
       --nmap samples/nmap.xml --nuclei samples/nuclei.jsonl --target http://lab.local -o output

# 2. Run real scanners against YOUR lab target (installed tools are used, missing ones skipped)
python unified_scanner.py scan -t http://192.168.56.101 --tools nikto,nmap,nuclei --authorized

# 3. Tests
pip install pytest && pytest tests/
```
Install scanners: `sudo apt install nikto nmap`, Nuclei from projectdiscovery, ZAP via
`docker pull ghcr.io/zaproxy/zaproxy:stable` (runner falls back to Docker automatically).

## Safe test targets (legal)
DVWA, OWASP Juice Shop, WebGoat, Metasploitable 2 (all in a local VM/Docker), or
`http://testphp.vulnweb.com` (Acunetix's public test site).
```bash
docker run -d -p 3000:3000 bkimminich/juice-shop   # then target http://localhost:3000
```

## Legal / ethics
Scan only systems you own or have **written authorization** to test. The `scan` command refuses to run
without `--authorized`. Findings (esp. Nikto severity) are heuristic - validate manually before reporting.

## Suggested report/viva points
1. Why aggregate? Each scanner has different coverage and false-positive profiles.
2. Normalization & dedup logic, and corroboration as a confidence signal.
3. Limitations: no authenticated scanning, heuristic Nikto severity, URL-based dedup only.
4. Future work: CVSS/EPSS enrichment, PDF export, authenticated ZAP contexts, DefectDojo/SARIF export, CI/CD integration.
