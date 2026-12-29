"""The public quickstart must remain executable against the actual services."""
from pathlib import Path
import subprocess
import sys
import tempfile


def test_peer_revival_example():
    example = Path(__file__).resolve().parents[1] / "examples" / "peer_revival.py"
    with tempfile.TemporaryDirectory() as working_dir:
        result = subprocess.run(
            [sys.executable, "-u", str(example)],
            cwd=working_dir,
            capture_output=True,
            text=True,
            timeout=30,
        )
    assert result.returncode == 0, result.stdout + result.stderr
    expected = [
        "Agent A: 100 units | Agent B: 0 units",
        "Agent B inference: DENIED (insufficient_funds)",
        "Agent A transfers 10 units to Agent B: COMPLETED",
        "Agent A: 90 units | Agent B: 10 units",
        "Agent B inference: SUCCEEDED (synthetic provider)",
        "Verified charge: 0.037 units",
        "Agent A: 90 units | Agent B: 9.963 units",
        "Provider revenue: 0.037 units",
        "PASS: receipt, ledger and replay checks verified.",
    ]
    position = 0
    for line in expected:
        position = result.stdout.index(line, position) + len(line)
