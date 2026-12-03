"""Strict, local TOML policy configuration (no network or code execution)."""

import tomllib
from dataclasses import dataclass
from pathlib import Path

SHELLS = frozenset(
    {"sh", "bash", "dash", "zsh", "fish", "csh", "tcsh", "ksh", "mksh", "ash"}
)
HIGH_RISK = frozenset(
    {"nginx", "apache2", "httpd", "postgres", "mysqld", "mariadbd", "redis-server"}
)
EXPECTED = frozenset(
    {
        "gnome-terminal",
        "gnome-terminal-",
        "konsole",
        "xterm",
        "alacritty",
        "kitty",
        "bash",
        "sh",
        "dash",
        "zsh",
        "fish",
        "csh",
        "tcsh",
        "ksh",
        "mksh",
        "ash",
        "tmux",
        "tmux: server",
        "screen",
        "wezterm-gui",
    }
)


@dataclass(frozen=True)
class Policy:
    shells: frozenset[str] = SHELLS
    high_risk: frozenset[str] = HIGH_RISK
    expected: frozenset[str] = EXPECTED
    allowed_pairs: frozenset[tuple[str, str]] = frozenset()


def _names(value, field):
    if not isinstance(value, list) or not all(
        isinstance(v, str)
        and v
        and v == v.strip()
        and len(v) <= 255
        and not any(ord(c) < 32 or ord(c) == 127 for c in v)
        and "/" not in v
        for v in value
    ):
        raise ValueError(f"{field}: expected a list of nonempty process basenames")
    return frozenset(value)


def load_policy(path: str | Path | None = None) -> Policy:
    if path is None:
        return Policy()
    with Path(path).open("rb") as handle:
        config = tomllib.load(handle)
    if set(config) - {"shells", "high_risk", "expected", "allowed_pairs"}:
        raise ValueError("Unknown policy setting")
    defaults = Policy()
    names = {
        field: (
            _names(config[field], field)
            if field in config
            else getattr(defaults, field)
        )
        for field in ("shells", "high_risk", "expected")
    }
    if not names["shells"] or names["high_risk"] & names["expected"]:
        raise ValueError("Shell list cannot be empty; parent groups must be disjoint")
    pairs = config.get("allowed_pairs", [])
    if not isinstance(pairs, list):
        raise ValueError("allowed_pairs must be a list")
    allowed = set()
    for pair in pairs:
        if not isinstance(pair, dict) or set(pair) != {"parent", "child"}:
            raise ValueError("Each allowed pair requires parent and child")
        _names([pair["parent"], pair["child"]], "allowed_pairs")
        if pair["child"] not in names["shells"]:
            raise ValueError("Allowed child must be a configured shell")
        allowed.add((pair["parent"], pair["child"]))
    return Policy(**names, allowed_pairs=frozenset(allowed))
