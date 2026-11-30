"""Named password policies: simple pass/fail rules, checked against an Analysis.

No composition rules (forced symbols, mixed case, ...): research (e.g. NIST SP 800-63B)
shows they push people toward predictable patterns instead of real strength. Length,
estimated strength and "is this already known to attackers" are what matters.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .analyzer import Analysis, analyze
from .friendly import generate_password


@dataclass(frozen=True)
class Policy:
    key: str
    min_length: int = 12
    min_bits: float = 40.0
    forbid_common: bool = True
    forbid_breached: bool = True
    max_age_days: int | None = None  # None: no staleness rule (the default built-in policies have none)


PRESETS: dict[str, Policy] = {
    "basic": Policy("basic", min_length=8, min_bits=28.0),
    "nist": Policy("nist", min_length=8, min_bits=0.0, forbid_common=True, forbid_breached=True),
    "strong": Policy("strong", min_length=12, min_bits=60.0),
}

REASONS = ("too_short", "weak", "common", "breached", "stale")


@dataclass
class PolicyResult:
    passed: bool
    reasons: list[str] = field(default_factory=list)


def evaluate(a: Analysis, policy: Policy, age_days: int | None = None) -> PolicyResult:
    """`age_days` (how long since the password was last changed) only matters when the
    policy sets `max_age_days`, and only when it is actually known (e.g. from a CSV's
    last-changed column); unknown age never fails a policy on its own."""
    reasons: list[str] = []
    if a.length < policy.min_length:
        reasons.append("too_short")
    if a.estimated_bits < policy.min_bits:
        reasons.append("weak")
    kinds = set(a.pattern_kinds)
    if policy.forbid_common and "common_password" in kinds:
        reasons.append("common")
    if policy.forbid_breached and "breached" in kinds:
        reasons.append("breached")
    if policy.max_age_days is not None and age_days is not None and age_days > policy.max_age_days:
        reasons.append("stale")
    return PolicyResult(not reasons, reasons)


def from_dict(data: dict, key: str = "custom") -> Policy:
    """Build a Policy from a plain dict (e.g. loaded from JSON); unknown keys are ignored."""
    max_age = data.get("max_age_days")
    return Policy(
        key=str(data.get("key", key)) or key,
        min_length=int(data.get("min_length", 12)),
        min_bits=float(data.get("min_bits", 40.0)),
        forbid_common=bool(data.get("forbid_common", True)),
        forbid_breached=bool(data.get("forbid_breached", True)),
        max_age_days=int(max_age) if max_age is not None else None,
    )


def load_file(path: str | Path) -> Policy:
    """Load a custom policy from a small JSON file, e.g.:

    {"key": "internal", "min_length": 14, "min_bits": 50, "forbid_common": true,
     "forbid_breached": true, "max_age_days": 365}

    Every field is optional; missing ones fall back to the same defaults as `Policy`.
    `max_age_days` only has an effect when the audited file has a last-changed-date
    column; a password whose age cannot be determined never fails on this alone.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("a policy file must contain a single JSON object")
    return from_dict(data)


def generate_compliant(policy: Policy, max_attempts: int = 20) -> str:
    """A freshly generated, random password guaranteed to satisfy `policy`.

    `generate_password` already mixes every character class, so this normally succeeds on
    the first try; the loop (bounded, never infinite) only matters for an unusually strict
    custom policy that asks for more length or strength than the default 16 characters give.
    """
    length = max(policy.min_length, 16)
    password = ""
    for _ in range(max_attempts):
        password = generate_password(length)
        if evaluate(analyze(password), policy).passed:
            return password
        length += 4
    return password


def generate_bulk(policy: Policy, count: int, max_attempts: int = 20) -> list[str]:
    """`count` freshly generated, independent passwords, each satisfying `policy` - for
    provisioning several new accounts at once rather than replacing an existing weak one."""
    return [generate_compliant(policy, max_attempts) for _ in range(count)]
