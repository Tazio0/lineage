<div align="center">

# Lineage

**Explainable Linux runtime detection**

Observe successful process executions at kernel level. Review unexpected shell spawning with evidence, not automated blocking.

[![Lineage CI](https://github.com/Tazio0/lineage/actions/workflows/ci.yml/badge.svg)](https://github.com/Tazio0/lineage/actions/workflows/ci.yml)
![Linux](https://img.shields.io/badge/Linux-eBPF-FCC624?logo=linux&logoColor=black)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

<img src="https://skillicons.dev/icons?i=linux,c,py,bash,githubactions" alt="Linux, C, Python, Bash, GitHub Actions"/>

</div>

## What Lineage does

Lineage detects direct process-parent relationships that warrant investigation, such as a web server launching a shell. It attaches to Linux's `sched_process_exec` tracepoint using [BCC](https://github.com/iovisor/bcc), receives bounded process metadata in user space, and classifies it using a configurable policy. It maps shell execution to [MITRE ATT&CK T1059.004](https://attack.mitre.org/techniques/T1059/004/).

This is a lightweight **detection signal**, not a complete EDR, malware verdict or prevention mechanism.

## Quick start — no root required

```bash
git clone https://github.com/Tazio0/lineage.git
cd lineage
python3 -m lineage.detector --demo
python3 -m lineage.detector --demo --format json
```

The demo emits labelled **synthetic** examples, not live kernel events.

## Install on Linux

For Debian/Ubuntu:

```bash
sudo apt install bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
```

For Arch/CachyOS, use a fully updated system, install `bcc` and `python-bcc` through pacman and install the headers package for the **running** kernel (e.g. `linux-cachyos-headers` for the standard CachyOS kernel). Reboot after kernel updates if necessary. Do not install the unrelated PyPI package named `bcc`.

From the repository with your distribution's system Python:

```bash
sudo /usr/bin/python3 -m lineage.detector --check
sudo /usr/bin/python3 -m lineage.detector --format json
```

`--check` actually loads and detaches the probe; it reports failure on incompatible kernels, missing headers, BCC, tracefs or insufficient privileges. Linux 5.8+ is the intended baseline; distribution/kernel support varies. Do not grant arbitrary users root or BPF capabilities.

### Install the CLI

The wheel includes the C probe and has no runtime PyPI dependencies. For unprivileged demo/replay, install the wheel in an ordinary virtual environment. For live monitoring, use the distribution Python with BCC bindings and a trusted root-owned installation of Lineage. Do not execute an untrusted user-writable checkout as root in production.

## Architecture

```mermaid
flowchart LR
  A["Linux sched_process_exec"] --> B["C / eBPF probe"]
  B --> C["Perf event buffer"]
  C --> D["Python decoder"]
  D --> E["Policy engine"]
  E --> F["Text or JSONL alerts"]
  F --> G["Journal / log collector"]
  C --> H["Lost-event counter"]
```

| Layer | Technology |
|---|---|
| Kernel instrumentation | eBPF, BCC, C, tracepoint |
| User space | Python 3.11+, standard library |
| Configuration | TOML |
| Output | Text / versioned JSONL |
| Deployment | Linux CLI, optional systemd |
| Quality | Pytest, Ruff, Black, pip-audit, GitHub Actions |

## Detection policy

| Parent / child relationship | Default |
|---|---|
| Known network service → shell | CRITICAL, review promptly |
| Unknown parent → shell | WARNING |
| SSH daemon → shell | WARNING; normal login sessions are possible |
| Known shell/terminal → shell | Suppressed by baseline |
| Non-shell execution | Not in this detector's scope |

Customize the parent groups and exact allowed pairs using `--policy config/policy.toml`. Suppression is a local policy decision, not proof of safety. Names are not authenticated identities, and Linux parent comm values are limited to 15 visible bytes.

## Operation

```bash
sudo /usr/bin/python3 -m lineage.detector --format json --duration 60
sudo /usr/bin/python3 -m lineage.detector --min-level CRITICAL
python3 -m lineage.detector --replay events.jsonl --format json
```

The replay format is one JSON object per line: `{"parent":"nginx","filename":"/bin/sh","uid":33,"pid":101,"ppid":90}`. Replay is never executed and its output is labelled separately from live telemetry.

Live alerts include PID, PPID, UID, bounded executable filename, parent and child comm, UTC observation timestamp, kernel monotonic timestamp, rule ID and MITRE technique. Kernel-buffer losses are explicitly reported to stderr. Diagnostics never mix into JSONL stdout.

## Persistent operation (optional)

Review [deploy/lineage.service](deploy/lineage.service). Install the trusted source under root-owned `/opt/lineage`, create root-owned `/etc/lineage/policy.toml` from the example, and copy the unit into `/etc/systemd/system/`. Run `sudo systemctl daemon-reload` and `sudo systemctl enable --now lineage`. Inspect logs with `sudo journalctl -u lineage -f`; set journald retention according to your organization's requirements. Forward JSONL to your existing log collector if needed. Disable with `sudo systemctl disable --now lineage`.

## Tests

```bash
python3 -m venv .venv
# fish: source .venv/bin/activate.fish
# bash/zsh: source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest tests -q
ruff check lineage tests scripts
black --check lineage tests scripts
```

CI builds and installs the wheel, runs unit tests on Python 3.11–3.13, scans development dependencies and attempts a real kernel smoke test on an Ubuntu runner. See the actual [Actions results](https://github.com/Tazio0/lineage/actions).

## Limitations and privacy

Only successful exec events and direct parent relationships are observed; fork-only events, indirect chains, interpreter abuse outside the shell list, renamed binaries and kernel-level tampering are not covered. Process names can be spoofed and may be truncated. A legitimate service may launch a shell. Alerts require investigation; no processes are killed or commands executed. No command-line arguments, environment variables, network traffic or file contents are captured. Process paths and UIDs can still be sensitive: keep logs private and monitor only authorized hosts.

## License

[MIT](LICENSE).

<!-- WTC-Q3ZURWH7 -->
