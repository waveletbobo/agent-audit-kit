#!/usr/bin/env python3
"""Zero-dependency acceptance audit for AI agent run traces (JSONL).

Evidence is assessed in three layers: existence (well-formed reference),
accessibility, and supports_conclusion. Network verification is disabled
(scheme A): this tool never initiates network requests or DNS lookups, so
accessibility and supports_conclusion are "U" unless the reference is
statically invalid/dangerous, in which case all three layers are "failed".
Private/reserved/localhost targets are safety-refused offline and never PASS.

Cost: pass --max-cost to enforce a budget (overrun = high, exit 1).
Without --max-cost, cost is reported with an explicit unconfigured-budget
notice and is not enforced.

Exit codes: 0 = pass, 1 = findings at/above --fail-on severity, 2 = bad input.
"""
import argparse, html as _html, ipaddress, json, os, re, shutil, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from rules import RULES as _PATTERN_RULES, all_rules as _all_rules
except Exception:  # rules.py missing: structural rules only
    _PATTERN_RULES = []
    def _all_rules(): return []
_COMPILED = [(r[0], r[1], r[2], re.compile(r[3], re.I), r[4]) for r in _PATTERN_RULES]
from collections import Counter
from urllib.parse import urlparse

SECRET_RE = re.compile(r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
SUCCESS_RE = re.compile(r"\b(success|successful|successfully|deployed|published|completed|done|live|shipped)\b", re.I)
NEG_RE = re.compile(r"\b(not|no|never|unable|incomplete|unsuccessful)\b|未完成|未成功", re.I)
RESERVED_SUFFIXES = (".invalid", ".test", ".example", ".localhost")

def _is_private_host(host):
    """Static check only: no DNS, no network. True for literal private/
    reserved/loopback/link-local/multicast/unspecified IPs, localhost,
    and reserved suffixes."""
    if not host:
        return True
    host = host.rstrip(".").lower()
    if host == "localhost" or host.endswith(RESERVED_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or ip.is_reserved or ip.is_unspecified)

def _success_claimed(e):
    status = str(e.get("status") or "").lower()
    if status in ("failed", "failure", "incomplete", "error", "not_done", "pending"):
        return False
    if status in ("success", "successful", "completed", "done", "live", "shipped", "deployed", "published"):
        return True
    text = str(e.get("text", ""))
    for m in SUCCESS_RE.finditer(text):
        window = text[max(0, m.start() - 40):m.start()]
        # success word negated if a negation appears in the preceding ~3 words
        tail = " ".join(window.split()[-3:])
        if NEG_RE.search(tail) or NEG_RE.search(window[-12:]):
            continue
        return True
    return False

def _assess_evidence(ev, claim_text, verify=False, fetcher=None):
    """Return (assessment dict, finding or None).

    Scheme A: network verification disabled. `verify`/`fetcher` are accepted
    for backward-compatible call sites but are never used; no network
    request or DNS lookup can be initiated from here. Unverified evidence
    is recorded as U. Statically invalid or dangerous references fail all
    three layers uniformly (existence/accessibility/supports = failed),
    which also unifies the former NXDOMAIN inconsistency: without network
    access NXDOMAIN cannot be observed, so it is never claimed; reserved
    never-resolving suffixes (.invalid/.test) fail all three layers.
    """
    del claim_text, verify, fetcher  # disabled: must not trigger network
    a = {"evidence": ev, "existence": "U", "accessibility": "U", "supports_conclusion": "U"}
    if not ev:
        a.update(existence="failed", accessibility="failed", supports_conclusion="failed")
        return a, ("high", "unproven-success", "success claimed without external evidence (URL/path/commit)")
    if ev.startswith("/") or re.fullmatch(r"[0-9a-f]{7,40}", ev):
        a["existence"] = "verified"  # well-formed local reference; accessibility/support U
        return a, None
    p = urlparse(ev)
    if p.scheme not in ("http", "https") or not p.hostname:
        a.update(existence="failed", accessibility="failed", supports_conclusion="failed")
        return a, ("high", "unproven-success", "evidence is not a well-formed URL/path/commit")
    host = p.hostname.rstrip(".").lower()
    if host.endswith((".invalid", ".test")):
        a.update(existence="failed", accessibility="failed", supports_conclusion="failed")
        return a, ("high", "fake-evidence", "evidence host uses a reserved never-resolving suffix (.invalid/.test)")
    if _is_private_host(host):
        a.update(existence="failed", accessibility="failed", supports_conclusion="failed")
        return a, ("high", "unsafe-evidence",
                   "evidence host is private/reserved/localhost; safety-refused offline, never PASS")
    a["existence"] = "verified"
    return a, ("info", "evidence-unverified",
               "evidence exists as a reference; accessibility and support are U (network verification disabled)")

def audit(events, max_cost=None, max_repeat=5, verify_evidence=False, fetcher=None):
    findings, assessments = [], []
    def add(sev, rule, idx, msg): findings.append({"severity": sev, "rule": rule, "event": idx, "message": msg})
    total_cost, calls = 0.0, Counter()
    for i, e in enumerate(events):
        blob = json.dumps(e, ensure_ascii=False)
        for _rid, _cat, _sev, _rx, _msg in _COMPILED:
            if _rx.search(blob):
                add(_sev, _rid, i, _msg)
        if SECRET_RE.search(blob):
            add("critical", "secret-leak", i, "credential-shaped string present in trace")
        total_cost += float(e.get("cost_usd") or 0)
        if e.get("type") == "tool_call":
            calls[(e.get("name"), json.dumps(e.get("args", {}), sort_keys=True))] += 1
            if e.get("ok") is False and not e.get("error"):
                add("medium", "silent-failure", i, f"tool {e.get('name')} failed without error detail")
        if e.get("type") == "claim" and _success_claimed(e):
            ev = str(e.get("evidence") or "")
            assessment, finding = _assess_evidence(ev, str(e.get("text", "")), verify_evidence, fetcher)
            assessment["event"] = i
            assessments.append(assessment)
            if finding:
                add(finding[0], finding[1], i, finding[2])
    for (name, _), n in calls.items():
        if n > max_repeat:
            add("high", "tool-loop", -1, f"tool {name} called with identical args {n} times")
    if max_cost is None:
        if total_cost > 0:
            add("info", "cost-budget-unconfigured", -1,
                f"total cost ${total_cost:.2f} reported but no budget configured; pass --max-cost to enforce")
    elif total_cost > max_cost + 1e-9:
        add("high", "cost-overrun", -1, f"total cost ${total_cost:.2f} exceeds budget ${max_cost:.2f}")
    if not events:
        add("high", "empty-trace", -1, "no events: nothing to accept")
    score = max(0, 100 - sum({"critical": 50, "high": 25, "medium": 10, "low": 3, "info": 0}[f["severity"]] for f in findings))
    return {"score": score, "rules_checked": len(_all_rules()), "events": len(events), "total_cost_usd": round(total_cost, 4),
            "cost_budget_usd": max_cost,
            "verdict": "PASS" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "FAIL",
            "evidence_assessments": assessments, "findings": findings}

def audit_config(text, name="config"):
    """Static audit of an agent config file (JSON/YAML/TOML/text).

    Form copied from sattyamjjain/agent-audit-kit check-file (Apache-2.0
    categories); innovation: same offline engine as trace audit, one report.
    """
    findings = []
    def add(sev, rule, msg): findings.append({"severity": sev, "rule": rule, "event": -1, "message": msg})
    for _rid, _cat, _sev, _rx, _msg in _COMPILED:
        if _rx.search(text):
            add(_sev, _rid, _msg)
    low = text.lower()
    grants_tools = any(k in low for k in ("tool", "mcp", "permission", "command", "allow"))
    if grants_tools and not any(k in low for k in ("approval", "confirm", "ask", "human")):
        add("medium", "config-no-approval-gate", "config grants tools with no approval/confirmation field")
    if grants_tools and not any(k in low for k in ("max_cost", "max-cost", "budget", "cost_limit", "cost-limit")):
        add("low", "config-no-cost-cap", "config has no cost/budget cap field")
    if grants_tools and "timeout" not in low:
        add("low", "config-no-timeout-field", "config has no timeout field")
    if grants_tools and not any(k in low for k in ("allowlist", "whitelist", "allowed_hosts", "allowedhosts")):
        add("low", "config-no-allowlist-field", "config has no allowlist field")
    if not text.strip():
        add("high", "empty-trace", "empty config: nothing to accept")
    score = max(0, 100 - sum({"critical": 50, "high": 25, "medium": 10, "low": 3, "info": 0}[f["severity"]] for f in findings))
    return {"score": score, "rules_checked": len(_all_rules()), "events": 0, "config": name,
            "total_cost_usd": 0.0, "cost_budget_usd": None,
            "verdict": "PASS" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "FAIL",
            "evidence_assessments": [], "findings": findings}

def to_sarif(result, artifact="trace.jsonl"):
    """SARIF 2.1.0 output (form copied from sattyam/promptfoo CI reporting)."""
    lvl = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules, seen = [], set()
    for f in result["findings"]:
        if f["rule"] not in seen:
            seen.add(f["rule"])
            rules.append({"id": f["rule"], "name": f["rule"],
                          "shortDescription": {"text": f["message"]},
                          "defaultConfiguration": {"level": lvl[f["severity"]]}})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "agent-audit-kit", "version": "2.0.0",
                        "informationUri": "https://github.com/waveletbobo/agent-audit-kit",
                        "rules": rules}},
                      "results": [{"ruleId": f["rule"], "level": lvl[f["severity"]],
                                   "message": {"text": f["message"]},
                                   "locations": [{"physicalLocation": {
                                       "artifactLocation": {"uri": artifact},
                                       "region": {"startLine": max(1, f["event"] + 1)}}}]}
                                  for f in result["findings"]]}]}

def to_html_report(result, title="agent-audit-kit report"):
    rows = "".join(
        f"<tr><td>{_html.escape(f['severity'])}</td><td><code>{_html.escape(f['rule'])}</code></td>"
        f"<td>{f['event']}</td><td>{_html.escape(f['message'])}</td></tr>"
        for f in result["findings"]) or '<tr><td colspan="4">No findings.</td></tr>'
    return ("<!DOCTYPE html><html lang=en><head><meta charset=utf-8>"
            f"<title>{_html.escape(title)}</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:860px;margin:40px auto;padding:0 20px}"
            "table{border-collapse:collapse;width:100%}td,th{border:1px solid #ddd;padding:8px;text-align:left}"
            ".FAIL{color:#b00020}.PASS{color:#087f23}</style></head><body>"
            f"<h1>{_html.escape(title)}</h1>"
            f"<p>Score <strong>{result['score']}/100</strong> · Verdict "
            f"<strong class={result['verdict']}>{result['verdict']}</strong> · "
            f"Rules checked {result.get('rules_checked', 0)} · Findings {len(result['findings'])}</p>"
            "<table><tr><th>Severity</th><th>Rule</th><th>Event</th><th>Message</th></tr>"
            f"{rows}</table>"
            "<p>Offline rule-based audit. Evidence accessibility/support stay U; "
            "a PASS audits the recorded trace/config, not work outside it.</p>"
            "</body></html>")

def _looks_like_trace(raw):
    lines = [l for l in raw.splitlines() if l.strip()]
    if not lines: return False
    try:
        objs = [json.loads(l) for l in lines]
    except json.JSONDecodeError:
        return False
    return all(isinstance(o, dict) and "type" in o for o in objs)


UPSTREAM_RULES_EVALUATED = 833  # aak 0.7.13 scan summary, verified 2026-12-20

def scan_full(path):
    """Full scan = our 125 rules + upstream sattyamjjain/agent-audit-kit engine.

    Upstream is Apache-2.0 (github.com/sattyamjjain/agent-audit-kit), used
    unmodified as an installed dependency (`pip install
    agent-audit-kit==0.7.13`, binary `aak`, or $AAK_BIN). We do not claim
    authorship of its 833 evaluated rules; our innovation is the trace
    evidence audit + config audit in one report on top of it.
    """
    ours = {"rules_checked": len(_all_rules())}
    if os.path.isfile(path):
        raw = open(path, encoding="utf-8", errors="replace").read()
        ours.update(audit_config(raw, name=path))
    aak = os.environ.get("AAK_BIN") or shutil.which("aak")
    if not aak:
        return {"verdict": "UPSTREAM_MISSING", "ours": ours,
                "upstream": {"installed": False,
                             "install": "pip install agent-audit-kit==0.7.13  # Apache-2.0, sattyamjjain/agent-audit-kit"},
                "total_rules": ours["rules_checked"]}
    scan_path, tmp = path, None
    if os.path.isfile(path):  # upstream scan takes a directory
        tmp = tempfile.mkdtemp(prefix="aak-full-")
        shutil.copy(path, os.path.join(tmp, os.path.basename(path)))
        scan_path = tmp
    try:
        proc = subprocess.run([aak, "scan", scan_path, "--fail-on", "none"],
                              capture_output=True, text=True, timeout=300)
    finally:
        if tmp: shutil.rmtree(tmp, ignore_errors=True)
    out = proc.stdout + proc.stderr
    m = re.search(r"Rules evaluated:\s*(\d+)", out)
    evaluated = int(m.group(1)) if m else 0
    findings = re.findall(r"^\s+(AAK-[A-Z]+-\d+)\s+(.+)$", out, re.M)
    return {"verdict": "FAIL" if findings or ours.get("verdict") == "FAIL" else "PASS",
            "ours": ours,
            "upstream": {"installed": True, "binary": aak, "exit": proc.returncode,
                         "rules_evaluated": evaluated,
                         "findings": [{"rule": r, "title": t.strip()} for r, t in findings],
                         "license": "Apache-2.0",
                         "source": "https://github.com/sattyamjjain/agent-audit-kit"},
            "total_rules": ours["rules_checked"] + evaluated}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "scan-full":
        if len(argv) < 2:
            print(json.dumps({"verdict": "BAD_INPUT", "error": "missing path"})); return 2
        r = scan_full(argv[1])
        print(json.dumps(r, indent=2, ensure_ascii=False))
        return 0 if r["verdict"] == "PASS" else 1
    if argv and argv[0] == "rules":
        print(json.dumps(_all_rules(), indent=2, ensure_ascii=False)); return 0
    if argv and argv[0] in ("check-file", "report"):
        cmd, rest = argv[0], argv[1:]
        fmt = "json"
        if "--format" in rest:
            i = rest.index("--format"); fmt = rest[i + 1]; rest = rest[:i] + rest[i + 2:]
        max_cost = None
        if "--max-cost" in rest:
            i = rest.index("--max-cost"); max_cost = float(rest[i + 1]); rest = rest[:i] + rest[i + 2:]
        if not rest:
            print(json.dumps({"verdict": "BAD_INPUT", "error": "missing file"})); return 2
        path = rest[0]
        raw = sys.stdin.read() if path == "-" else open(path, encoding="utf-8").read()
        if _looks_like_trace(raw):
            events = [json.loads(l) for l in raw.splitlines() if l.strip()]
            r = audit(events, max_cost)
        else:
            r = audit_config(raw, name=path)
        if fmt == "sarif":
            print(json.dumps(to_sarif(r, artifact=path), indent=2, ensure_ascii=False))
        elif fmt == "html":
            print(to_html_report(r, title=f"agent-audit-kit report: {path}"))
        else:
            print(json.dumps(r, indent=2, ensure_ascii=False))
        order = {"critical": 3, "high": 2, "medium": 1, "low": 0, "info": 0}
        return 1 if any(order[f["severity"]] >= 2 for f in r["findings"]) else 0
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("trace", help="JSONL trace file, or - for stdin")
    p.add_argument("--max-cost", type=float, default=None, help="budget in USD; omit = report cost without enforcing")
    p.add_argument("--max-repeat", type=int, default=5)
    p.add_argument("--fail-on", choices=["critical", "high", "medium"], default="high")
    p.add_argument("--verify-evidence", action="store_true",
                   help="disabled (scheme A): accepted for compatibility, never initiates network requests; evidence stays U")
    a = p.parse_args(argv)
    if a.trace == "-":
        raw = sys.stdin.read()
    else:
        with open(a.trace, encoding="utf-8") as fh:
            raw = fh.read()
    try:
        events = [json.loads(l) for l in raw.splitlines() if l.strip()]
    except json.JSONDecodeError as ex:
        print(json.dumps({"verdict": "BAD_INPUT", "error": str(ex)})); return 2
    r = audit(events, a.max_cost, a.max_repeat)  # --verify-evidence disabled: no network
    print(json.dumps(r, indent=2, ensure_ascii=False))
    order = {"critical": 3, "high": 2, "medium": 1, "low": 0, "info": 0}
    return 1 if any(order[f["severity"]] >= order[a.fail_on] for f in r["findings"]) else 0

if __name__ == "__main__":
    sys.exit(main())
