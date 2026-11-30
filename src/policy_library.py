"""A small local library of named custom policies, so a recurring custom policy does not
need to be loaded from a file path every time: save it once (by name), then select it by
that name anywhere a policy name is accepted, alongside the built-in `basic`/`nist`/
`strong` presets. Stored next to settings.json (see settings.config_dir()).
"""

from __future__ import annotations

import json
from pathlib import Path

from . import policy as policy_mod
from .settings import config_dir


def _file() -> Path:
    return config_dir() / "policies.json"


def load_all() -> dict[str, dict]:
    try:
        data = json.loads(_file().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def names() -> list[str]:
    return sorted(load_all())


def get(name: str) -> policy_mod.Policy | None:
    data = load_all()
    if name not in data:
        return None
    return policy_mod.from_dict(data[name], key=name)


def save(name: str, policy: policy_mod.Policy) -> bool:
    """Save `policy` under `name` (overwriting any existing one with that name).
    Returns False if the library could not be written (e.g. a read-only config dir)."""
    data = load_all()
    data[name] = {
        "min_length": policy.min_length, "min_bits": policy.min_bits,
        "forbid_common": policy.forbid_common, "forbid_breached": policy.forbid_breached,
        "max_age_days": policy.max_age_days,
    }
    try:
        _file().parent.mkdir(parents=True, exist_ok=True)
        _file().write_text(json.dumps(data, indent=2), encoding="utf-8")
        return True
    except OSError:
        return False


def delete(name: str) -> bool:
    """Remove a saved policy. Returns False if it was not there, or could not be written."""
    data = load_all()
    if name not in data:
        return False
    del data[name]
    try:
        _file().write_text(json.dumps(data, indent=2), encoding="utf-8")
        return True
    except OSError:
        return False
