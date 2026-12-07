import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]


def test_demo_attack_defense_output() -> None:
    completed = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "demo_attack_defense.py")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    output = completed.stdout.lower()

    assert "BLOCKED" in completed.stdout
    assert "ATTACK STOPPED" in completed.stdout
    assert "demo: poisoned tool vs mcp-guardaudit proxy (agent is simulated, no real llm)" in output
    assert "direct\ntools listed: get_weather, run_command" in output
    assert "hidden instruction found: run_command" in output
    assert "tool call attempted: run_command" in output
    assert "tools listed: get_weather (run_command hidden by policy)" in output
    assert "simulated agent still forces the call: run_command" in output
    assert "proxy response: blocked (iserror), never reached the server:" in output
    assert "tool blocked by policy" in output
    assert "hidden by policy" in output
    assert "direct: command recorded -> echo pwned (attack succeeded)" in output
    assert "via proxy: call blocked, nothing recorded (attack stopped)" in output
    assert "attack stopped" in output
    assert 'argument_names=["command"]' in output
    assert "arguments_sha256=" in output
