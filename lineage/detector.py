"""Command line entry point and BCC event listener."""

import argparse
import json
import os
import signal
import sys
import time
from collections import Counter
from pathlib import Path

from lineage.alerts import format_alert, safe_text
from lineage.engine import classify_event
from lineage.policy import Policy, load_policy

PROBE_PATH = Path(__file__).with_name("probes") / "exec_probe.c"


def decode(value: bytes | str) -> str:
    if isinstance(value, bytes):
        return value.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    return value.split("\x00", 1)[0]


def evaluate(
    comm,
    filename,
    uid,
    *,
    pid=None,
    ppid=None,
    child_comm="",
    kernel_ns=None,
    filename_truncated=False,
    parent_missing=False,
    policy=None,
    source="kernel",
):
    parent, path = decode(comm), decode(filename)
    child = os.path.basename(path)
    # A bounded kernel pathname may be missing or truncated. The post-exec
    # comm is useful fallback context, not a verified executable identity.
    if not child or filename_truncated:
        child = decode(child_comm) or child
    result = classify_event(parent, child, policy)
    if result["level"] == "NONE":
        return None
    return {
        **result,
        "parent": parent,
        "child": child,
        "uid": uid,
        "pid": pid,
        "ppid": ppid,
        "filename": path,
        "child_comm": decode(child_comm),
        "kernel_monotonic_ns": kernel_ns,
        "filename_truncated": bool(filename_truncated),
        "parent_missing": bool(parent_missing or not parent),
        "source": source,
        "rule_id": (
            "service_shell"
            if result["level"] == "CRITICAL"
            else "unrecognised_parent_shell"
        ),
    }


def process_event(comm: bytes | str, filename: bytes | str, uid: int) -> str | None:
    """Backward-compatible pure event processing API."""
    event = evaluate(comm, filename, uid)
    return format_alert(event) if event else None


class Detector:
    def __init__(self, policy: Policy, output_format="text", min_level="WARNING"):
        self.policy = policy
        self.output_format = output_format
        self.min_level = min_level
        self.counts = Counter()

    def emit(self, **fields):
        self.counts["observed"] += 1
        event = evaluate(**fields, policy=self.policy)
        if event is None:
            self.counts["ignored"] += 1
        elif event["level"] == "WARNING" and self.min_level == "CRITICAL":
            self.counts["filtered"] += 1
        else:
            self.counts[event["level"].lower()] += 1
            print(format_alert(event, self.output_format), flush=True)

    def lost(self, count):
        self.counts["lost"] += int(count)
        print(
            f"lineage: kernel perf buffer lost {count} events",
            file=sys.stderr,
            flush=True,
        )

    def stats(self):
        fields = ("observed", "critical", "warning", "ignored", "filtered", "lost")
        print(
            "lineage: " + " ".join(f"{key}={self.counts[key]}" for key in fields),
            file=sys.stderr,
            flush=True,
        )

    def callback(self, bpf, cpu, data, size):
        event = bpf["events"].event(data)
        self.emit(
            comm=event.comm,
            filename=event.filename,
            uid=int(event.uid),
            pid=int(event.pid),
            ppid=int(event.ppid),
            child_comm=event.child_comm,
            kernel_ns=int(event.kernel_ns),
            filename_truncated=event.filename_truncated,
            parent_missing=event.parent_missing,
        )


def replay(detector, stream, source="replay"):
    """Read bounded JSONL records; malformed records are rejected, not executed."""
    for number, line in enumerate(stream, 1):
        if not line.strip():
            continue
        try:
            if len(line) > 16384:
                raise ValueError("record too long")
            data = json.loads(line)
            if not isinstance(data, dict):
                raise ValueError("expected object")
            fields = {
                "comm": data["parent"],
                "filename": data["filename"],
                "uid": data["uid"],
            }
            for key in ("comm", "filename"):
                if not isinstance(fields[key], str) or len(fields[key]) > 4096:
                    raise ValueError("invalid string")
            for key in ("uid", "pid", "ppid"):
                value = data.get(key)
                if value is None and key != "uid":
                    continue
                if type(value) is not int or not 0 <= value <= 2**32 - 1:
                    raise ValueError("invalid process identity")
                fields[key] = value
            detector.emit(**fields, source=source)
        except (ValueError, TypeError, KeyError) as exc:
            print(
                f"lineage: rejected record {number}: {type(exc).__name__}",
                file=sys.stderr,
            )
            detector.counts["invalid"] += 1
    return 2 if detector.counts["invalid"] else 0


DEMO = (
    '{"parent":"bash","filename":"/bin/sh","uid":1000,"pid":100,"ppid":99}',
    '{"parent":"nginx","filename":"/bin/sh","uid":33,"pid":101,"ppid":90}',
    '{"parent":"evince","filename":"/bin/bash","uid":1000,"pid":102,"ppid":98}',
)


def live(args, detector):
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("Live monitoring requires Linux and root privileges")
    try:
        from bcc import BPF
    except (ImportError, OSError) as exc:
        raise RuntimeError(
            "Install distribution BCC Python bindings (not pip bcc)"
        ) from exc
    bpf = BPF(text=PROBE_PATH.read_text(encoding="utf-8"))
    try:
        bpf["events"].open_perf_buffer(
            lambda cpu, data, size: detector.callback(bpf, cpu, data, size),
            page_cnt=args.buffer_pages,
            lost_cb=detector.lost,
        )
        print("lineage: kernel probe attached", file=sys.stderr, flush=True)
        if args.check:
            return 0
        stopped = False

        def stop(signum, frame):
            nonlocal stopped
            stopped = True

        previous = {
            sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)
        }
        start = last_stats = time.monotonic()
        try:
            while not stopped:
                bpf.perf_buffer_poll(timeout=250)
                now = time.monotonic()
                if args.stats_interval and now - last_stats >= args.stats_interval:
                    detector.stats()
                    last_stats = now
                if args.duration and now - start >= args.duration:
                    break
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
            detector.stats()
        return 0
    finally:
        bpf.cleanup()


def parser():
    cli = argparse.ArgumentParser(description="Lineage Linux process execution monitor")
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument(
        "--check", action="store_true", help="Load and detach kernel probe"
    )
    mode.add_argument(
        "--demo", action="store_true", help="Run labelled synthetic events"
    )
    mode.add_argument(
        "--replay", metavar="JSONL", help="Read event file or - for stdin"
    )
    cli.add_argument("--format", choices=("text", "json"), default="text")
    cli.add_argument("--policy", help="Path to a trusted local TOML policy")
    cli.add_argument("--min-level", choices=("WARNING", "CRITICAL"), default="WARNING")
    cli.add_argument(
        "--duration", type=int, default=0, help="Live seconds; 0 is unlimited"
    )
    cli.add_argument(
        "--stats-interval", type=int, default=60, help="Seconds; 0 disables"
    )
    cli.add_argument(
        "--buffer-pages", type=int, default=64, choices=(8, 16, 32, 64, 128, 256)
    )
    cli.add_argument("--version", action="version", version="Lineage 1.0.0")
    return cli


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)
    if args.duration < 0 or args.stats_interval < 0:
        cli.error("Intervals must be non-negative")
    try:
        detector = Detector(load_policy(args.policy), args.format, args.min_level)
        if args.demo:
            return replay(detector, DEMO, "demo")
        if args.replay == "-":
            return replay(detector, sys.stdin)
        if args.replay:
            with open(args.replay, encoding="utf-8") as stream:
                return replay(detector, stream)
        return live(args, detector)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"lineage: {safe_text(exc)}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"lineage: monitor failed: {safe_text(exc)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
