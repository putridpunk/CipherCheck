"""Optional per-project or per-user default CLI options, so recurring flags do not need
to be repeated on every run. CLI-only: never used by the desktop app, and never changes
how a password is analysed - only which options the CLI applies when you did not pass
them yourself on the command line.

Looked for, in order, as `.ciphercheck.json` in the current directory, then in the user's
config directory (see settings.config_dir()); the first one found is used, not merged
with the other. A plain JSON object with any of the supported keys, e.g.:

{"policy": "strong", "banned_words_file": "banned.txt", "lang": "pt"}
"""

from __future__ import annotations

import json
from pathlib import Path

from .settings import config_dir

FILENAME = ".ciphercheck.json"
# Only these CLI options can be defaulted this way.
SUPPORTED = ("policy", "policy_file", "banned_words_file", "profiles_file", "lang", "format",
            "jobs", "fail_under_grade", "fail_if_policy_fails", "delete_source")
PATH_FIELDS = ("policy_file", "banned_words_file", "profiles_file")


def _candidates() -> list[Path]:
    return [Path.cwd() / FILENAME, config_dir() / FILENAME]


def load() -> dict:
    """The first readable defaults file found, with unsupported keys dropped; an empty
    dict if none is found or it is not valid JSON."""
    for path in _candidates():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        out = {k: v for k, v in data.items() if k in SUPPORTED}
        for field in PATH_FIELDS:
            if field in out and out[field] is not None:
                out[field] = Path(out[field])
        return out
    return {}


def apply(args, defaults: dict) -> None:
    """Fill in any of `args`'s supported attributes that were not given on the command
    line (left at their argparse default of None/False) from `defaults`."""
    for key, value in defaults.items():
        if value in (None, False):
            continue
        if getattr(args, key, None) in (None, False):
            setattr(args, key, value)
