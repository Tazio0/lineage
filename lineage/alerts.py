"""Structured JSONL for log collectors, and safe text for terminals."""

import json
from datetime import datetime, timezone

MITRE_TAG = "T1059.004"


def safe_text(value) -> str:
    # Process names and filenames are untrusted: escape terminal controls.
    return "".join(
        c if c.isprintable() else f"\\u{ord(c):04x}" for c in str(value)
    )


def alert_record(event: dict) -> dict:
    return {
        "schema_version": 1,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "process_alert",
        "mitre": MITRE_TAG,
        **event,
    }


def format_alert(event: dict, output_format: str = "text") -> str:
    record = alert_record(event)
    if output_format == "json":
        return json.dumps(record, ensure_ascii=True, separators=(",", ":"))
    parent, child = safe_text(record["parent"]), safe_text(record["child"])
    identity = (
        f" pid={record['pid']} ppid={record['ppid']}"
        if record.get("pid") is not None else ""
    )
    return (
        f"[{record['timestamp']}] {record['level']}: "
        f"parent={parent} child={child} uid={record['uid']}{identity} "
        f"mitre={MITRE_TAG} — {safe_text(record['reason'])}"
    )
