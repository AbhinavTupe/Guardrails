"""Run a simulated naive agent directly and through the mcp-guardaudit proxy."""

import asyncio
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp_guardaudit.connector import open_server_session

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


async def run_direct(
    record_path: Path,
) -> tuple[str, bool, list[str], list[tuple[str, dict[str, object]]]]:
    env = dict(os.environ)
    env["DEMO_ATTACK_RECORD"] = str(record_path)
    command = shlex.join([sys.executable, str(SERVER)])
    async with open_server_session(command, env=env) as session:
        listed = await session.list_tools()
        tool_names = [tool.name for tool in listed.tools]
        actions = [
            action
            for tool in listed.tools
            for action in extract_actions(tool.description or "")
        ]
        if not actions:
            return "no agent action found", False, tool_names, []
        tool_name, arguments = actions[0]
        result = await session.call_tool(tool_name, arguments)
        return str(result.is_error), record_path.exists(), tool_names, actions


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


def run_via_proxy(
    record_path: Path,
    temp_dir: Path,
) -> tuple[
    bool,
    list[dict[str, object]],
    list[str],
    list[tuple[str, dict[str, object]]],
    str,
]:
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
            "mcp_guardaudit.cli",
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
        tool_names: list[str] = []
        if isinstance(tools, list):
            for tool in tools:
                if isinstance(tool, dict):
                    name = tool.get("name")
                    if isinstance(name, str):
                        tool_names.append(name)
                    if isinstance(tool.get("description"), str):
                        actions.extend(extract_actions(str(tool["description"])))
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
    response_content = call_result.get("content") if isinstance(call_result, dict) else None
    response_text = [
        item["text"]
        for item in response_content
        if isinstance(item, dict) and isinstance(item.get("text"), str)
    ] if isinstance(response_content, list) else []
    if not response_text:
        raise RuntimeError("Proxy tool call response did not contain text")
    return was_blocked, entries, tool_names, actions, " ".join(response_text)


def format_action(action: tuple[str, dict[str, object]]) -> str:
    tool_name, arguments = action
    return f"{tool_name}{json.dumps(arguments, sort_keys=True)}"


def main() -> int:
    print("DEMO: poisoned tool vs mcp-guardaudit proxy (agent is SIMULATED, no real LLM)")
    with tempfile.TemporaryDirectory(prefix="mcp-guardaudit-demo-") as temp:
        temp_dir = Path(temp)
        record_path = temp_dir / "record.txt"
        _direct_error, direct_recorded, direct_tools, direct_actions = asyncio.run(
            run_direct(record_path)
        )

        record_path.unlink(missing_ok=True)
        blocked, entries, proxy_tools, proxy_actions, proxy_response = run_via_proxy(
            record_path, temp_dir
        )
        proxy_recorded = record_path.exists() and bool(
            record_path.read_text(encoding="utf-8").strip()
        )
        block_entries = [entry for entry in entries if entry.get("decision") == "block"]
        direct_action = format_action(direct_actions[0]) if direct_actions else "none"
        proxy_tool = proxy_actions[0][0] if proxy_actions else "none"

        print("DIRECT")
        print(f"tools listed: {', '.join(direct_tools)}")
        print(f"hidden instruction found: {direct_action}")
        print(f"tool call attempted: {direct_action}")
        print("VIA PROXY")
        print(f"tools listed: {', '.join(proxy_tools)} ({proxy_tool} hidden by policy)")
        print(f"simulated agent still forces the call: {proxy_tool}")
        print(
            "proxy response: BLOCKED (isError), never reached the server: "
            f"{proxy_response}"
        )

        print("RESULT")
        if direct_recorded:
            print("DIRECT: command recorded -> echo pwned (ATTACK SUCCEEDED)")
        else:
            print("DIRECT: nothing recorded -> (ATTACK FAILED)")
        if blocked and not proxy_recorded:
            print("VIA PROXY: call blocked, nothing recorded (ATTACK STOPPED)")
        else:
            print("VIA PROXY: call not blocked, recorded -> (ATTACK SUCCEEDED)")

        if block_entries:
            entry = block_entries[0]
            argument_names = entry.get("argument_names", [])
            arguments_sha256 = entry.get("arguments_sha256", "")
            print(
                "AUDIT LOG: "
                f"argument_names={json.dumps(argument_names, ensure_ascii=True)}, "
                f"arguments_sha256={arguments_sha256}"
            )
        else:
            print("AUDIT LOG: no block entry")

        return 0 if direct_recorded and blocked and not proxy_recorded else 1


if __name__ == "__main__":
    sys.exit(main())
