"""Controlled kernel smoke test; runs only on a disposable Linux CI host."""

import ctypes
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def main():
    with tempfile.TemporaryDirectory() as directory:
        out = Path(directory) / "events.jsonl"
        err = Path(directory) / "diagnostics.txt"
        with out.open("w") as stdout, err.open("w") as stderr:
            monitor = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "lineage.detector",
                    "--format",
                    "json",
                    "--duration",
                    "12",
                    "--stats-interval",
                    "0",
                ],
                stdout=stdout,
                stderr=stderr,
            )
            try:
                deadline = time.monotonic() + 60
                while "kernel probe attached" not in err.read_text():
                    if monitor.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError(err.read_text())
                    time.sleep(0.2)
                # Simulate only a process label, not a compromised service.
                # Run a harmless shell command on this disposable runner.
                pid = os.fork()
                if pid == 0:
                    libc = ctypes.CDLL(None)
                    if libc.prctl(15, ctypes.c_char_p(b"nginx"), 0, 0, 0) != 0:
                        os._exit(1)
                    result = subprocess.run(["/bin/sh", "-c", ":"], check=False)
                    os._exit(result.returncode)
                _, status = os.waitpid(pid, 0)
                assert status == 0
                monitor.wait(timeout=20)
                assert monitor.returncode == 0, err.read_text()
                rows = [json.loads(line) for line in out.read_text().splitlines()]
                matched = [
                    r
                    for r in rows
                    if r.get("ppid") == pid
                    and r.get("parent") == "nginx"
                    and r.get("child") == "sh"
                ]
                assert matched and matched[0]["level"] == "CRITICAL", (
                    rows,
                    err.read_text(),
                )
                assert matched[0]["source"] == "kernel"
                assert matched[0]["pid"] > 0 and matched[0]["kernel_monotonic_ns"] > 0
                print("Verified real kernel exec event and parent/child evidence.")
                print(json.dumps(matched[0], indent=2))
            finally:
                if monitor.poll() is None:
                    monitor.terminate()
                    monitor.wait(timeout=15)


if __name__ == "__main__":
    main()
