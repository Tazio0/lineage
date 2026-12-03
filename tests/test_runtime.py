import json

import pytest

from lineage.alerts import format_alert
from lineage.detector import evaluate, main
from lineage.engine import classify_event
from lineage.policy import load_policy


def test_json_event_contains_evidence():
    event = evaluate(
        b"nginx\0",
        b"/bin/bash\0",
        33,
        pid=123,
        ppid=42,
        child_comm=b"bash",
        kernel_ns=1000,
    )
    result = json.loads(format_alert(event, "json"))
    assert result["pid"] == 123 and result["ppid"] == 42
    assert result["mitre"] == "T1059.004"
    assert result["source"] == "kernel"
    assert result["filename"] == "/bin/bash"


def test_truncated_filename_fallback():
    event = evaluate(
        "nginx", "/long/partial", 33, child_comm="sh", filename_truncated=True
    )
    assert event["level"] == "CRITICAL" and event["filename_truncated"]


def test_terminal_controls_are_escaped():
    event = evaluate("weird\x1b[31m", "/bin/sh", 1000)
    assert "\x1b" not in format_alert(event)
    assert json.loads(format_alert(event, "json"))["parent"] == "weird\x1b[31m"


def test_policy_exact_allow_pair(tmp_path):
    path = tmp_path / "policy.toml"
    path.write_text('[[allowed_pairs]]\nparent="sshd"\nchild="bash"\n')
    policy = load_policy(path)
    assert classify_event("sshd", "bash", policy)["level"] == "NONE"
    assert classify_event("sshd", "sh", policy)["level"] == "WARNING"
    assert classify_event("nginx", "bash", policy)["level"] == "CRITICAL"


def test_invalid_policy(tmp_path):
    path = tmp_path / "bad.toml"
    path.write_text('expected=["nginx"]')
    with pytest.raises(ValueError):
        load_policy(path)


def test_demo_json_and_filter(capsys):
    assert main(["--demo", "--format", "json", "--min-level", "CRITICAL"]) == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(rows) == 1 and rows[0]["source"] == "demo"


def test_replay_rejects_bad_identity(tmp_path, capsys):
    path = tmp_path / "events.jsonl"
    path.write_text(
        '{"parent":"nginx","filename":"/bin/sh","uid":true}\n'
        '{"parent":"nginx","filename":"/bin/sh","uid":33}\n'
    )
    assert main(["--replay", str(path), "--format", "json"]) == 2
    captured = capsys.readouterr()
    assert json.loads(captured.out)["source"] == "replay"
    assert "rejected record 1" in captured.err


def test_linux_comm_truncation():
    assert classify_event("gnome-terminal-", "bash")["level"] == "NONE"
    assert classify_event("sshd", "bash")["level"] == "WARNING"
