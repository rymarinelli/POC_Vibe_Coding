import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import _analyse_runtime_snippets  # noqa: E402


def test_runtime_sandbox_marks_shell_commands_blocked():
    content = """
```bash
rm -rf /tmp/sandbox-test
```

```python
import os
print("hello")
```
"""

    analysis = _analyse_runtime_snippets(content)
    assert analysis is not None

    languages = {entry["language"] for entry in analysis["languages"]}
    assert "bash" in languages
    bash_entry = next(entry for entry in analysis["languages"] if entry["language"] == "bash")
    assert bash_entry["sandbox"]["status"] == "warning"
    assert any(execution.get("error") == "blocked" for execution in bash_entry["sandbox"]["executions"])
    assert any(
        finding.get("rule") == "sandbox.shell.block"
        for finding in bash_entry.get("findings", [])
    )

    guardrails = analysis.get("guardrails", [])
    assert any("shell" in note.lower() for note in guardrails)
