import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]


def test_demo_attack_defense_side_by_side() -> None:
    completed = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "demo_attack_defense.py")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    output = completed.stdout.lower()

    assert "agent is simulated" in output
    assert "direct = the server recorded the command: echo pwned" in output
    assert "via proxy = blocked, nothing recorded" in output
    assert "audit log shows the block = yes" in output
