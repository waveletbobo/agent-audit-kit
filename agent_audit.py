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
import argparse, ipaddress, json, re, sys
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
    return {"score": score, "events": len(events), "total_cost_usd": round(total_cost, 4),
            "cost_budget_usd": max_cost,
            "verdict": "PASS" if score >= 80 and not any(f["severity"] in ("critical", "high") for f in findings) else "FAIL",
            "evidence_assessments": assessments, "findings": findings}

def main(argv=None):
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
