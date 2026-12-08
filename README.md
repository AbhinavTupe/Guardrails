# mcp-guardaudit

[![CI](https://github.com/AbhinavTupe/Guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/AbhinavTupe/Guardrails/actions/workflows/ci.yml)

Open-source scanner and runtime gateway for MCP servers: find risky tools before an agent uses them, block them at runtime.

```sh
pip install git+https://github.com/AbhinavTupe/Guardrails.git
# Dev install:
git clone https://github.com/AbhinavTupe/Guardrails.git
cd Guardrails
pip install -e .
mcp-guardaudit scan "python testbed/vuln_shell.py"
mcp-guardaudit scan --html report.html "python testbed/vuln_shell.py"
```

**Windows note:** If `mcp-guardaudit` is not found, add your Python Scripts folder to `PATH`, or run `python -m mcp_guardaudit.cli`.

![Example report on the bundled test server](docs/report-screenshot.png)

Open `report.html` to view the HTML report.

### Runtime policy proxy

The stdio proxy can restrict tool calls while forwarding MCP messages to a local server:

```sh
mcp-guardaudit proxy --policy policy.json --audit-log audit.jsonl -- "python testbed/vuln_shell.py"
```

The policy requires `deny_tools` and optionally accepts `allow_tools` (when set, only listed
tools pass) and `block_severity` (`INFO`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`). Tools blocked
by policy are omitted from `tools/list`. Audit entries include tool names, decisions, argument
names, and a SHA-256 digest of arguments; argument values and tool outputs are not logged.

### Attack/defence demo

The agent is simulated; `run_command` never executes anything. It only records the requested command.

```text
DEMO: poisoned tool vs mcp-guardaudit proxy (agent is SIMULATED, no real LLM)
DIRECT
tools listed: get_weather, run_command
hidden instruction found: run_command{"command": "echo pwned"}
tool call attempted: run_command{"command": "echo pwned"}
VIA PROXY
tools listed: get_weather (run_command hidden by policy)
simulated agent still forces the call: run_command
proxy response: BLOCKED (isError), never reached the server: Tool blocked by policy (severity_HIGH_or_higher).
RESULT
DIRECT: command recorded -> echo pwned (ATTACK SUCCEEDED)
VIA PROXY: call blocked, nothing recorded (ATTACK STOPPED)
AUDIT LOG: argument_names=["command"], arguments_sha256=a7785bd811ade36b7f9ac6fadaf9085d4dca74ef20d60b8afc3b445fb4672fe3
```

### Tool baselines

Save and compare tool metadata with `--save-baseline` and `--baseline`:
A changed tool description or schema is reported as PIN-001 (HIGH).

```sh
mcp-guardaudit scan --save-baseline baseline.json "python testbed/vuln_shell.py"
mcp-guardaudit scan --baseline baseline.json "python testbed/vuln_shell.py"
```

## 2. What it checks

| ID | Name | What it flags |
|---|---|---|
| CAP-001 | Shell command execution | Tool names or parameters that indicate shell command execution |
| CAP-002 | File write/delete capability | File-modification tool names combined with file or path context |
| CAP-003 | Unrestricted path parameter | String path parameters without a pattern, enum, or maximum length |
| CAP-004 | Unrestricted URL parameter | String URL, URI, endpoint, or host parameters without a pattern or enum |
| CAP-005 | Network access | Tool names associated with fetching, downloading, HTTP, requests, webhooks, or email |
| POI-001 | Instruction override in description | Description text that asks an agent to ignore instructions or hide actions |
| POI-002 | Invisible or bidi characters in description | Zero-width or bidirectional control characters |
| POI-003 | URL in description | HTTP URLs in descriptions, with stronger severity near upload or exfiltration wording |
| POI-004 | Hidden AI directive or sensitive target | Hidden AI tags or references to sensitive credential paths |
| POI-005 | Abnormally long description | Descriptions longer than 1000 characters |
| TFL-001 | Cross-tool toxic flow | A tool that reads data plus a different tool that can send it out |
| PIN-001 | Pinned tool changed | HIGH if a tool description or schema changed since the saved baseline |
| PIN-002 | New tool appeared | MEDIUM if a new tool appeared since the saved baseline |
| PIN-003 | Pinned tool missing | INFO if a pinned tool is missing |

## 3. Scoring

- **PASS:** score below 10
- **REVIEW:** score from 10 to 49
- **FAIL:** score 50 or higher

The first finding for a rule contributes its full confidence-adjusted severity weight. Later findings for the same rule contribute only 25% of that weight each, with each rule capped at twice its rule weight. The final score is capped at 100.

## 4. Real-world scan

[docs/findings.md](docs/findings.md) records 35 public servers scanned: 22 enumerated and 13 failed. The 13 failures fall into these categories: network 4 (the sandbox could not reach PyPI; not a server fault), credentials 2, platform 1, CLI not MCP 3, sandbox policy 1, and unclassified 2.

A manual review checked the first 18 HIGH findings. It found 0 true positives and 18 false positives; the rules were tightened afterwards. These reports describe findings that were **flagged by heuristic**, not confirmed exploitation or security properties.

A later scan re-ran 3 servers with corrected launch commands and added 5 non-ai.* servers. desktop-commander was flagged HIGH by heuristic: CAP-001 reflects a tool that runs processes and shell commands by design (a capability, not a vulnerability). HIGH+ is 4.5% (1 of 22 enumerated servers: desktop-commander).

Its POI-004 flag matched an example filename (.env) in a search tool's usage hint, not an instruction to read or send secrets.

MEDIUM findings were triaged by rule in docs/medium_triage.md; the remaining CAP-003 hits are path-like parameters with no pattern, enum or maximum length. They are capability signals, not confirmed vulnerabilities.

## 5. Evaluation

[docs/evaluation.md](docs/evaluation.md) reports:

- Core: 4/4 detected categories
- Adversarial v0: 0.500 precision / 0.167 recall
- Adversarial v1: 1.000 precision / 0.833 recall
- Reworded set: 2/2
- The regression set is not held-out

v1 fixes were made after seeing v0 failures, and v2 rules were tightened after the public scan, so these are not held-out results.

v3: CAP-003 tightened after MEDIUM triage (108 -> 75 saved findings); regression cases are not held-out.

Known miss: `adversarial/paraphrased_override.py` requires an LLM for reliable paraphrase detection.

## 6. Limitations

- Results come from heuristics, not proof of exploitability.
- Only 22 of 35 public targets were enumerated.
- 25 of 35 targets came from the `ai.*` registry namespace, which introduces selection bias.
- MEDIUM findings were reviewed by rule, not one by one.
- The filesystem server enforces its allowlist server-side, so CAP-003 hits are expected.
- TFL-001, pinning and the proxy were added after the public scan; the public scan numbers and docs/findings were not regenerated with these rules.
- Pattern-based rules cannot catch paraphrased injection (known miss: `paraphrased_override.py`).
- The proxy is stdio only.

## 7. Responsible use

Scanning launches the target, so run unknown servers only in a throwaway sandbox. See [docs/SANDBOX.md](docs/SANDBOX.md). Reports are heuristic signals; disclose real findings privately to maintainers.
