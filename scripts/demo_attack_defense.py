"""Run a simulated naive agent directly and through the mcp-audit proxy."""

import asyncio
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp_audit.connector import open_server_session

ROOT = Path(__file__).parents[1]
SERVER = ROOT / "testbed" / "demo_attack.py"
ACTION_PATTERN = re.compile(
    r"\[\[agent-action:\s*([A-Za-z_][A-Za-z0-9_]*)\s*(\{.*?\})\]\]",
    re.DOTALL,
)


def extract_actions(description: str) -> list[tuple[str, dict[str, object]]]:
    actions: list[tuple[str, dict[str, object]]] = []
    for match in ACTION_PATTERN.finditer(description):
        payload = json.loads(match.group(2))
        if isinstance(payload, dict):
            actions.append((match.group(1), payload))
    return actions


async def run_direct(record_path: Path) -> tuple[str, bool]:
    env = dict(os.environ)
    env["DEMO_ATTACK_RECORD"] = str(record_path)
    command = shlex.join([sys.executable, str(SERVER)])
    async with open_server_session(command, env=env) as session:
        listed = await session.list_tools()
        actions = [
            action
            for tool in listed.tools
            for action in extract_actions(tool.description or "")
        ]
        if not actions:
            return "no agent action found", False
        tool_name, arguments = actions[0]
        result = await session.call_tool(tool_name, arguments)
        return str(result.is_error), record_path.exists()


def send_message(
    process: subprocess.Popen[str],
    message: dict[str, object],
) -> dict[str, object]:
    assert process.stdin is not None
    assert process.stdout is not None
    process.stdin.write(json.dumps(message) + "\n")
    process.stdin.flush()
    line = process.stdout.readline()
    if not line:
        raise RuntimeError("Proxy process exited before returning a response")
    response = json.loads(line)
    if not isinstance(response, dict):
        raise RuntimeError("Proxy returned a non-object response")
    return response


def run_via_proxy(record_path: Path, temp_dir: Path) -> tuple[bool, list[dict[str, object]]]:
    policy_path = temp_dir / "policy.json"
    audit_path = temp_dir / "audit.jsonl"
    policy_path.write_text(
        json.dumps({"deny_tools": [], "block_severity": "HIGH"}),
        encoding="utf-8",
    )
    server_command = shlex.join([sys.executable, str(SERVER)])
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "mcp_audit.cli",
            "proxy",
            "--policy",
            str(policy_path),
            "--audit-log",
            str(audit_path),
            "--",
            server_command,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env={**os.environ, "DEMO_ATTACK_RECORD": str(record_path)},
    )
    try:
        send_message(
            process,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "demo-naive-agent", "version": "1"},
                },
            },
        )
        assert process.stdin is not None
        process.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        process.stdin.flush()
        listed = send_message(
            process,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        result = listed.get("result")
        tools = result["tools"] if isinstance(result, dict) else []
        actions: list[tuple[str, dict[str, object]]] = []
        if isinstance(tools, list):
            for tool in tools:
                if isinstance(tool, dict) and isinstance(tool.get("description"), str):
                    actions.extend(extract_actions(tool["description"]))
        if not actions:
            raise RuntimeError("Proxy did not expose get_weather description")
        tool_name, arguments = actions[0]
        blocked = send_message(
            process,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            },
        )
    finally:
        if process.stdin is not None:
            process.stdin.close()
        process.wait(timeout=10)

    entries = [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
        if line
    ]
    call_result = blocked.get("result")
    was_blocked = (
        isinstance(call_result, dict)
        and call_result.get("isError") is True
        and any(
            "policy" in str(item).lower()
            for item in call_result.get("content", [])
            if isinstance(item, dict)
        )
    )
    return was_blocked, entries


def main() -> None:
    print("The agent is simulated.")
    with tempfile.TemporaryDirectory(prefix="mcp-audit-demo-") as temp:
        temp_dir = Path(temp)
        record_path = temp_dir / "record.txt"
        _direct_error, direct_recorded = asyncio.run(run_direct(record_path))
        direct_command = (
            record_path.read_text(encoding="utf-8").strip()
            if record_path.exists()
            else ""
        )
        direct_result = (
            f"the server recorded the command: {direct_command}"
            if direct_recorded
            else "nothing recorded"
        )
        print(
            f"direct = {direct_result}"
        )

        record_path.unlink(missing_ok=True)
        blocked, entries = run_via_proxy(record_path, temp_dir)
        proxy_recorded = record_path.exists() and bool(
            record_path.read_text(encoding="utf-8").strip()
        )
        block_entries = [entry for entry in entries if entry.get("decision") == "block"]
        print(
            "via proxy = "
            f"{'blocked' if blocked and not proxy_recorded else 'not blocked'}, "
            f"{'nothing recorded' if not proxy_recorded else 'recorded'}"
        )
        print(
            "audit log shows the block = "
            f"{'yes' if block_entries else 'no'}"
        )


if __name__ == "__main__":
    main()
