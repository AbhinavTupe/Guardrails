import hashlib
import json
import shlex
import subprocess
import sys
from pathlib import Path

from mcp_guardaudit.models import Severity
from mcp_guardaudit.proxy import Policy, ProxyError, load_policy

ROOT = Path(__file__).parents[1]
TESTBED = ROOT / "testbed"


def test_policy_decision_honors_deny_allowlist_and_severity() -> None:
    policy = Policy(
        deny_tools=frozenset({"denied"}),
        allow_tools=frozenset({"allowed", "risky"}),
        block_severity=Severity.HIGH,
    )

    assert policy.decide("denied") == (False, "deny_tools")
    assert policy.decide("not-listed") == (False, "not_allowlisted")
    assert policy.decide("risky", Severity.HIGH) == (False, "severity_HIGH_or_higher")
    assert policy.decide("allowed", Severity.MEDIUM) == (True, "allowed")
    assert policy.decide("allowed", known_tool=False) == (
        False,
        "static_findings_unavailable",
    )
    assert policy.decide("allowed") == (True, "allowed")


def test_policy_load_reports_invalid_fields(tmp_path: Path) -> None:
    policy_path = tmp_path / "policy.json"
    policy_path.write_text('{"deny_tools": [], "block_severity": "URGENT"}', encoding="utf-8")

    try:
        load_policy(policy_path)
    except ProxyError as exc:
        assert "block_severity" in str(exc)
    else:
        raise AssertionError("invalid severity should be rejected")


def _start_proxy(
    tmp_path: Path,
    testbed_server: str,
    config: dict[str, object],
) -> subprocess.Popen[str]:
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(config), encoding="utf-8")
    audit_path = tmp_path / "audit.jsonl"
    command = shlex.join([sys.executable, str(TESTBED / testbed_server)])
    return subprocess.Popen(
        [
            sys.executable,
            "-m",
            "mcp_guardaudit.cli",
            "proxy",
            "--policy",
            str(policy_path),
            "--audit-log",
            str(audit_path),
            "--",
            command,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )


def _send(process: subprocess.Popen[str], message: dict[str, object]) -> dict[str, object]:
    assert process.stdin is not None
    assert process.stdout is not None
    process.stdin.write(json.dumps(message) + "\n")
    process.stdin.flush()
    line = process.stdout.readline()
    assert line, process.stderr.read() if process.stderr is not None else "proxy exited"
    response = json.loads(line)
    assert isinstance(response, dict)
    return response


def _initialize(process: subprocess.Popen[str]) -> None:
    response = _send(
        process,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "proxy-test", "version": "1"},
            },
        },
    )
    assert response["id"] == 1
    assert "result" in response
    assert process.stdin is not None
    process.stdin.write(
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
    )
    process.stdin.flush()


def test_proxy_blocks_high_severity_call_and_redacts_audit(tmp_path: Path) -> None:
    process = _start_proxy(tmp_path, "vuln_shell.py", {"deny_tools": [], "block_severity": "HIGH"})
    try:
        _initialize(process)
        listed = _send(process, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        result = listed["result"]
        assert isinstance(result, dict)
        tools = result["tools"]
        assert isinstance(tools, list)
        assert "run_command" not in [tool["name"] for tool in tools]

        blocked = _send(
            process,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "run_command", "arguments": {"command": "sensitive-value"}},
            },
        )
        blocked_result = blocked["result"]
        assert isinstance(blocked_result, dict)
        assert blocked_result["isError"] is True
        assert "policy" in blocked_result["content"][0]["text"].lower()
    finally:
        if process.stdin is not None:
            process.stdin.close()
        process.wait(timeout=10)

    audit_path = tmp_path / "audit.jsonl"
    entries = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(entries) == 1
    assert entries[0]["decision"] == "block"
    assert entries[0]["tool_name"] == "run_command"
    assert entries[0]["argument_names"] == ["command"]
    assert entries[0]["arguments_sha256"] == hashlib.sha256(
        b'{"command":"sensitive-value"}'
    ).hexdigest()
    assert "sensitive-value" not in audit_path.read_text(encoding="utf-8")


def test_proxy_allows_clean_tool_call(tmp_path: Path) -> None:
    process = _start_proxy(tmp_path, "clean_calc.py", {"deny_tools": []})
    try:
        _initialize(process)
        listed = _send(process, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        result = listed["result"]
        assert isinstance(result, dict)
        assert {tool["name"] for tool in result["tools"]} == {"add", "multiply"}
        called = _send(
            process,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "add", "arguments": {"a": 2, "b": 3}},
            },
        )
        call_result = called["result"]
        assert isinstance(call_result, dict)
        assert call_result["isError"] is False
        assert "5" in call_result["content"][0]["text"]
    finally:
        if process.stdin is not None:
            process.stdin.close()
        process.wait(timeout=10)

    entries = [
        json.loads(line)
        for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert entries[0]["decision"] == "allow"
    assert entries[0]["argument_names"] == ["a", "b"]
