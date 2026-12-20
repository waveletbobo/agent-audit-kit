# agent-audit-kit (waveletbobo)

Zero-dependency, 125-rule audit for AI agent run traces and agent configs. Your agent says
"done" — this checks whether the trace contains the evidence the rules
require. It is not a general task-truth verification system: it audits the
recorded trace against fixed rules and cannot prove work outside that trace.
(Not the same-name MCP static scanner.)

> Issues / false positives: https://github.com/waveletbobo/agent-audit-kit/issues
>
> Project page / web playground: https://gate.wuqiongzhiwai.com/agent-audit-kit?src=github-audit-kit

## Why

Agent frameworks happily report success. Acceptance needs evidence:
a live URL, a commit, an order id, a readback. This kit audits a JSONL
event trace and fails the run when success is claimed without proof,
credentials leak into logs, a tool loops on identical args, failures are
silent, or cost overruns budget.

## Quick start (60 seconds, no install)

```bash
python3 agent_audit.py examples/good.jsonl   # PASS, exit 0
python3 agent_audit.py examples/bad.jsonl    # FAIL, exit 1
python3 -m unittest discover tests -v        # test suite (stdlib only)
cat trace.jsonl | python3 agent_audit.py - --max-cost 2.00
```

Verified 2026-12-18 (Python 3, zero dependencies). Sample output,
`examples/bad.jsonl` (exit 1):

```json
{
  "score": 65,
  "events": 2,
  "total_cost_usd": 0.0,
  "verdict": "FAIL",
  "findings": [
    {"severity": "medium", "rule": "silent-failure", "event": 0,
     "message": "tool deploy failed without error detail"},
    {"severity": "high", "rule": "unproven-success", "event": 1,
     "message": "success claimed without external evidence (URL/path/commit)"}
  ]
}
```

`examples/good.jsonl` scores 100, verdict PASS, exit 0.


## v2 (2026-12-20): 125 rules, config audit, SARIF/HTML reports

Form copied 1:1 from mature open-source audit tools, then narrowed to an
offline, zero-dependency, small-but-deep kit (our innovation):

| Copied form | Source (license) | Here |
|---|---|---|
| Rule categories + `check-file` + SARIF + GitHub Action + pre-commit + playground | sattyamjjain/agent-audit-kit, 833 rules (Apache-2.0) | 125 rules, `check-file`, `--format sarif/html`, Action + pre-commit in repo, web playground |
| Red-team/injection categories | promptfoo redteam (MIT), NVIDIA garak probes (Apache-2.0) | prompt-injection + shell-danger pattern families, offline |
| Secret shapes | gitleaks taxonomy (MIT) | 24 secret rules |
| Risk framing | OWASP LLM Top 10 | category names |

Patterns are implemented in `rules.py` (attribution in its header), not
verbatim copies. Innovation vs the above: one offline engine audits both
run traces (evidence for "done") and agent configs, no network/DNS, no
install, sub-second, evidence accessibility honestly stays `U`.

```bash
python3 agent_audit.py rules                                  # list all 125 rules (JSON)
python3 agent_audit.py check-file examples/configs/claude-code-risky.json   # FAIL 0, exit 1
python3 agent_audit.py check-file examples/configs/cursor-mcp-medium.json   # FAIL 49, exit 1
python3 agent_audit.py check-file examples/configs/safe-agent.yaml          # PASS 100, exit 0
python3 agent_audit.py report examples/bad.jsonl --format html > report.html
python3 agent_audit.py report examples/bad.jsonl --format sarif > report.sarif
```

Verified 2026-12-20: good trace 100 PASS exit 0, bad trace 65 FAIL exit 1,
3 config examples above, unit tests 17/17 OK.

## Trace format

One JSON object per line:

```json
{"type":"tool_call","name":"deploy","args":{"app":"demo"},"ok":true,"evidence":"https://example.com/health","cost_usd":0.02}
{"type":"claim","text":"Deployed successfully","evidence":"https://example.com/health"}
```

## Rules

| Rule | Severity | Meaning |
|---|---|---|
| `secret-leak` | critical | credential-shaped string in trace |
| `unproven-success` | high | success claimed without URL/path/commit evidence |
| `tool-loop` | high | same tool + identical args repeated > N (default 5) |
| `empty-trace` | high | no events, nothing to accept |
| `silent-failure` | medium | tool failed with no error detail |
| `fake-evidence` | high | evidence host reserved/never-resolving,  |
| `evidence-unverified` | info/medium | evidence accessibility/support is U (offline default, login wall, timeout, or private host refused) |
| `cost-overrun` | high | total `cost_usd` over configured `--max-cost` |
| `cost-budget-unconfigured` | info | cost reported but no `--max-cost` configured; not enforced |

Evidence is reported in three layers (`evidence_assessments`): existence, accessibility, and supports_conclusion. Network verification is disabled: this tool never initiates network requests or DNS lookups, accessibility/support stay `U`, and private/reserved/localhost evidence hosts are safety-refused offline and never PASS. `--verify-evidence` is accepted for compatibility but does nothing. Honest failure claims (`status: "failed"`, "not done") do not trigger `unproven-success`.

Exit codes: `0` pass · `1` findings at/above `--fail-on` · `2` bad input.
Drop it into CI as an acceptance gate after any agent job.

## Trust signals: verified run log

One-click check (copy-paste, no install, zero dependencies):

```bash
python3 agent_audit.py examples/good.jsonl --max-cost 2.00; echo exit=$?
python3 agent_audit.py examples/bad.jsonl --max-cost 2.00; echo exit=$?
python3 -m unittest discover tests
```

Verified locally 2026-12-20 (Python 3, offline, no network/DNS):

| Case | Score | Verdict | Exit |
|---|---:|---|---:|
| `examples/good.jsonl` | 100 | PASS | 0 |
| `examples/bad.jsonl` | 65 | FAIL | 1 |
| unit tests (`tests/`) | 17/17 OK | — | 0 |

Source under test: `agent_audit.py`, 273 lines + `rules.py`,
SHA256 `c08cb1cf08da37cd022eb3075043192addcdfe466f36827fc982480aaf2a07b6`.
Recompute it yourself: `sha256sum agent_audit.py`. If your hash differs,
the run log above does not describe your copy.

### Failure cases this kit is built to catch

- **Unproven success** (`examples/bad.jsonl`): agent claims "done" with no
  URL/path/commit evidence → `unproven-success`, FAIL 65, exit 1.
- **Fake evidence**: evidence on reserved `.invalid`/`.test` hosts →
  `fake-evidence`, FAIL. Private/localhost evidence hosts are
  safety-refused offline and never PASS.
- **Honest failure is not punished**: `status: "failed"` / "not done"
  claims pass the success-claim rule; only false success is flagged.
- **Cost overrun**: total `cost_usd` above `--max-cost` → `cost-overrun`,
  FAIL, exit 1. No budget configured → explicit
  `cost-budget-unconfigured` info finding, never silent.
- **Secret leak / tool loop / silent failure / empty trace**: see Rules.

### Honest boundaries

- Offline by design: evidence accessibility and support stay `U`
  (unverified). A real-looking URL with a fake path is **not** caught.
- Rule-based trace audit only. It cannot prove work outside the trace,
  and a PASS is not proof the underlying task truly succeeded.
- No external users, reviews, or stars are claimed here; judge by the
  run log, the tests, and the hash above.

## Pricing and scope

Currently free and MIT-licensed, with unlimited local runs. There is no
paid tier, hosted service, retention, alerting, or team-review offering.
Every rule above runs locally with the complete report; nothing is withheld
behind a paywall. If it saves you one false "done", tell us which rule you
want next via Issues.

## License

MIT


## Full scan: 958 rules (125 ours + 833 upstream)

`python3 agent_audit.py scan-full <path>` runs our 125-rule trace/config
audit plus the upstream [sattyamjjain/agent-audit-kit](https://github.com/sattyamjjain/agent-audit-kit)
engine (Apache-2.0, unmodified installed dependency, 833 rules evaluated in
v0.7.13) in one report: **958 rules total**. Install upstream with
`pip install -r requirements-upstream.txt`. Upstream rules are credited in
NOTICE; our innovation on top is trace-evidence auditing in the same report.
