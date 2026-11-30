"""Audit a whole file of (synthetic) passwords, using every CPU core.

Large files are read in chunks of lines; each chunk is analysed in a worker process and
only counters come back, so memory stays small and no password is kept or returned.

A `.csv`/`.tsv` file (e.g. a password manager export) is read as delimited text: comma,
semicolon and tab are all recognised (many European spreadsheets export with `;`, and
some managers export tab-separated). The header row is used to find a column that looks
like it holds passwords, and only that column is read. If the header also has a column
that looks like a site/account name, that (never the password itself) is kept alongside
the weakest entries and alongside groups of accounts that share a password, so the
dashboard can say *which* accounts to fix, not just how many; it is also used, if a
per-account profiles file was given, to flag a password built from that one account's
own personal information. A column that looks like a two-factor/TOTP flag raises the
priority of a weak entry that does not have it; a column that looks like a last-changed
date flags a password that has gone stale, independent of its strength; a column that
looks like a username/login flags accounts that reuse the same one on different sites -
a correlation risk on its own, regardless of the password.
"""

from __future__ import annotations

import csv
import os
import threading
from collections import Counter
from collections.abc import Callable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, ProcessPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import policy as policy_mod
from . import report
from .analyzer import analyze
from .reuse import ReuseTracker, UsernameTracker

CHUNK_LINES = 4000
MAX_WORKERS = 8
SMALL_FILE_BYTES = 256 * 1024  # below this, starting worker processes costs more than it saves
MAX_LABEL_LENGTH = 80
MAX_WORST_ENTRIES = 15
DELIMITED_SUFFIXES = (".csv", ".tsv")
STALE_DAYS_DEFAULT = 365  # independent of any policy: just a dashboard statistic
# Only these are worth flagging as "fix this first"; STRONG/VERY STRONG never are.
WORST_LABELS = ("VERY WEAK", "WEAK", "MODERATE")
_WORST_ORDER = {lbl: i for i, lbl in enumerate(WORST_LABELS)}
_FALSY_2FA = {"", "0", "false", "no", "off", "none", "disabled"}
_DATE_FORMATS = ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y", "%d/%m/%Y")

# Column names (lower-case) a password-manager export is likely to use.
PASSWORD_HEADERS = ("password", "login_password", "pass", "pwd", "passwd")
LABEL_HEADERS = ("name", "site", "url", "login_uri", "title", "hostname", "domain", "account")
USERNAME_HEADERS = ("username", "login", "user", "email", "login_username", "userid")
TWOFA_HEADERS = ("totp", "login_totp", "2fa", "mfa", "otp", "otp_secret")
DATE_HEADERS = ("last_modified", "modified", "updated", "changed", "password_changed", "last_changed")

# progress(lines_done, fraction_of_file_read)
Progress = Callable[[int, float], None]
Profiles = dict[str, list[str]]  # account/site label -> that account's own personal terms


class NoPasswordColumn(ValueError):
    """Raised when a .csv/.tsv file has no column that looks like it holds passwords."""


@dataclass(frozen=True)
class RowInfo:
    """Everything a CSV/TSV row's *other* columns can tell us (never the password itself)."""

    label: str | None = None
    has_2fa: bool | None = None
    age_days: int | None = None
    username: str | None = None


EMPTY_ROW_INFO = RowInfo()


@dataclass(frozen=True)
class WorstEntry:
    """One weak entry worth fixing first: the (non-secret) label and why, never the password."""

    label: str
    assessment: str
    kinds: tuple[str, ...]
    has_2fa: bool | None = None


class WorstTracker:
    """Keeps only the worst `MAX_WORST_ENTRIES` labelled entries seen, however many pass through."""

    def __init__(self) -> None:
        self.entries: list[WorstEntry] = []

    def add(self, label: str, assessment: str, kinds: list[str], has_2fa: bool | None = None) -> None:
        if assessment in _WORST_ORDER:
            self.entries.append(WorstEntry(label[:MAX_LABEL_LENGTH], assessment, tuple(kinds), has_2fa))

    def trim(self, n: int = MAX_WORST_ENTRIES) -> None:
        # Among entries of the same severity, one confirmed to have no 2FA is worth fixing first.
        self.entries.sort(key=lambda e: (_WORST_ORDER[e.assessment], 0 if e.has_2fa is False else 1,
                                        -len(e.kinds)))
        del self.entries[n:]

    def merge(self, other: "WorstTracker") -> None:
        self.entries.extend(other.entries)
        self.trim()

    def summary(self, n: int = MAX_WORST_ENTRIES) -> list[dict]:
        self.trim(n)
        return [{"label": e.label, "assessment": e.assessment, "kinds": list(e.kinds), "has_2fa": e.has_2fa}
                for e in self.entries]


@dataclass
class ChunkStats:
    """Everything a worker sends back for one chunk (no password text)."""

    n: int
    labels: Counter
    kinds: Counter
    bits: float
    length: int
    reuse: ReuseTracker
    worst: WorstTracker
    usernames: UsernameTracker
    stale: int = 0
    policy_passed: int = 0
    policy_failed: int = 0
    policy_reasons: Counter = field(default_factory=Counter)

    def merge(self, other: "ChunkStats") -> None:
        self.n += other.n
        self.labels.update(other.labels)
        self.kinds.update(other.kinds)
        self.bits += other.bits
        self.length += other.length
        self.reuse.merge(other.reuse)
        self.worst.merge(other.worst)
        self.usernames.merge(other.usernames)
        self.stale += other.stale
        self.policy_passed += other.policy_passed
        self.policy_failed += other.policy_failed
        self.policy_reasons.update(other.policy_reasons)


def _empty_stats() -> ChunkStats:
    return ChunkStats(0, Counter(), Counter(), 0.0, 0, ReuseTracker(), WorstTracker(), UsernameTracker())


def analyze_chunk(lines: list[tuple[bytes, RowInfo]], policy: policy_mod.Policy | None = None,
                  banned: list[str] | None = None, profiles: Profiles | None = None) -> ChunkStats:
    """Analyse raw (password line, row info) pairs. Module-level so workers can import it."""
    stats = _empty_stats()
    for raw, info in lines:
        pw = raw.rstrip(b"\r\n").decode("utf-8", "replace")
        if not pw:
            continue
        own_profile = profiles.get(info.label) if profiles and info.label else None
        a = analyze(pw, profile=own_profile, banned=banned)
        stats.n += 1
        stats.labels[a.label] += 1
        stats.kinds.update(a.pattern_kinds)
        stats.bits += a.estimated_bits
        stats.length += a.length
        stats.reuse.add(pw, info.label)
        if info.label:
            stats.worst.add(info.label, a.label, a.pattern_kinds, info.has_2fa)
        if info.username:
            stats.usernames.add(info.username, info.label)
        if info.age_days is not None and info.age_days > STALE_DAYS_DEFAULT:
            stats.stale += 1
        if policy is not None:
            result = policy_mod.evaluate(a, policy, info.age_days)
            if result.passed:
                stats.policy_passed += 1
            else:
                stats.policy_failed += 1
                stats.policy_reasons.update(result.reasons)
    stats.worst.trim()  # bound what a worker sends back, regardless of chunk size
    return stats


def _best_column(header: list[str], names: tuple[str, ...], contains: tuple[str, ...],
                 taken: set[int] | None = None) -> int | None:
    taken = taken or set()
    lower = [h.strip().lower() for h in header]
    for name in names:
        if name in lower and lower.index(name) not in taken:
            return lower.index(name)
    for i, h in enumerate(lower):
        if i not in taken and any(c in h for c in contains):
            return i
    return None


def _password_column(header: list[str]) -> int | None:
    """Index of the column most likely to hold passwords, or None if none looks like it."""
    return _best_column(header, PASSWORD_HEADERS, ("password", "pass", "pwd"))


@dataclass(frozen=True)
class Columns:
    """Which column of a CSV/TSV row is which (indexes), beyond the password itself."""

    password: int
    label: int | None = None
    twofa: int | None = None
    date: int | None = None
    username: int | None = None


def _detect_columns(header: list[str]) -> Columns:
    password = _password_column(header)
    if password is None:
        raise NoPasswordColumn("no password-like column found in the header")
    taken = {password}
    label = _best_column(header, LABEL_HEADERS, ("name", "site", "url", "uri", "title", "host", "domain"), taken)
    if label is not None:
        taken.add(label)
    twofa = _best_column(header, TWOFA_HEADERS, ("totp", "2fa", "mfa", "otp"), taken)
    if twofa is not None:
        taken.add(twofa)
    date = _best_column(header, DATE_HEADERS, ("modified", "updated", "changed", "date"), taken)
    if date is not None:
        taken.add(date)
    username = _best_column(header, USERNAME_HEADERS, ("username", "login", "user", "email"), taken)
    return Columns(password, label, twofa, date, username)


def _parse_2fa(value: str) -> bool:
    return value.strip().lower() not in _FALSY_2FA


def _parse_age_days(value: str, now: datetime) -> int | None:
    value = value.strip()
    if not value:
        return None
    for fmt in _DATE_FORMATS:
        try:
            dt = datetime.strptime(value, fmt)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max((now - dt).days, 0)
    try:  # a handful of other ISO 8601 variants strptime doesn't cover
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return max((now - dt).days, 0)


def _dialect(path: Path) -> type[csv.Dialect] | csv.Dialect:
    """Comma, semicolon or tab, detected from the file itself (`.tsv` is always tab)."""
    if path.suffix.lower() == ".tsv":
        return csv.excel_tab
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        sample = fh.read(4096)
    try:
        return csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        return csv.excel  # comma: the common default, and a reasonable fallback


def _csv_columns(path: Path, dialect: type[csv.Dialect] | csv.Dialect) -> Columns:
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        try:
            header = next(csv.reader(fh, dialect))
        except StopIteration:
            raise NoPasswordColumn("the file is empty") from None
        return _detect_columns(header)


def _csv_lines(path: Path, cols: Columns, dialect: type[csv.Dialect] | csv.Dialect,
               now: datetime) -> Iterator[tuple[bytes, RowInfo, int]]:
    """Yield (password line, row info, bytes consumed so far) for one column.

    `fh.tell()` cannot be used here (Python disallows it once a text file has been
    iterated), so progress is an estimate based on each row's own size; it is clamped
    to the file size by the caller and is only ever used for the progress bar.
    """
    consumed = 0
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.reader(fh, dialect)
        next(reader, None)  # header, already used to pick the columns
        for row in reader:
            consumed += len(",".join(row).encode("utf-8", "replace")) + 2
            if cols.password < len(row) and row[cols.password]:
                label = row[cols.label].strip() if cols.label is not None and cols.label < len(row) else None
                has_2fa = (_parse_2fa(row[cols.twofa])
                          if cols.twofa is not None and cols.twofa < len(row) else None)
                age_days = (_parse_age_days(row[cols.date], now)
                           if cols.date is not None and cols.date < len(row) else None)
                username = (row[cols.username].strip()
                           if cols.username is not None and cols.username < len(row) else None)
                info = RowInfo(label or None, has_2fa, age_days, username or None)
                yield row[cols.password].encode("utf-8", "replace") + b"\n", info, consumed


def _raw_lines(path: Path) -> Iterator[tuple[bytes, RowInfo, int]]:
    done = 0
    with path.open("rb") as fh:
        for line in fh:
            done += len(line)
            yield line, EMPTY_ROW_INFO, done


def _chunks(path: Path, chunk_lines: int, cols: Columns | None,
           dialect: type[csv.Dialect] | csv.Dialect | None, now: datetime):
    """Yield (lines, bytes_consumed_so_far); each line is (password_bytes, RowInfo)."""
    if cols is not None:
        assert dialect is not None  # always given together with cols
        source = _csv_lines(path, cols, dialect, now)
    else:
        source = _raw_lines(path)
    batch: list[tuple[bytes, RowInfo]] = []
    consumed = 0
    for line, info, done in source:
        batch.append((line, info))
        consumed = done
        if len(batch) >= chunk_lines:
            yield batch, consumed
            batch = []
    if batch:
        yield batch, consumed


def default_workers() -> int:
    return max(1, min(os.cpu_count() or 1, MAX_WORKERS))


def audit_file(path: str | Path, *, workers: int | None = None, progress: Progress | None = None,
               cancel: threading.Event | None = None, chunk_lines: int = CHUNK_LINES,
               policy: policy_mod.Policy | None = None, banned: list[str] | None = None,
               profiles: Profiles | None = None) -> dict | None:
    """Aggregate statistics for one-password-per-line `path`, or a `.csv`/`.tsv` export (the
    password column is detected from the header; raises NoPasswordColumn if none is found).
    A site/account-name column, if found, is used only to name the weakest entries, accounts
    that share a password, and (with `profiles`) which account's own information a password
    contains; a two-factor column raises a weak entry's priority if it is confirmed absent; a
    last-changed-date column flags a stale password - the password itself is never kept or
    returned.

    `banned` flags organisation-specific terms (e.g. its name) in every password; `profiles`
    maps an account/site label to that one account's own personal terms (name, birth date,
    ...), checked only against that account's password.

    Returns the aggregate dict (see report.aggregate_counts), or None when `cancel` was set.
    Raises OSError if the file cannot be read. `workers=1` stays in this process.
    """
    path = Path(path)
    size = max(path.stat().st_size, 1)
    is_delimited = path.suffix.lower() in DELIMITED_SUFFIXES
    dialect = _dialect(path) if is_delimited else None
    cols = _csv_columns(path, dialect) if dialect is not None else None
    now = datetime.now(timezone.utc)
    if workers is None:
        workers = 1 if size < SMALL_FILE_BYTES else default_workers()
    total = _empty_stats()

    def report_progress(consumed: int) -> None:
        if progress:
            progress(total.n, min(consumed / size, 1.0))

    if workers <= 1:
        for lines, consumed in _chunks(path, chunk_lines, cols, dialect, now):
            if cancel and cancel.is_set():
                return None
            total.merge(analyze_chunk(lines, policy, banned, profiles))
            report_progress(consumed)
    else:
        pending: dict[Future, int] = {}
        with ProcessPoolExecutor(max_workers=workers) as pool:
            def collect(block: bool) -> bool:
                """Merge finished chunks. Returns False if cancelled."""
                if not pending:
                    return True
                finished, _ = wait(list(pending), timeout=None if block else 0.0,
                                   return_when=FIRST_COMPLETED)
                for fut in finished:
                    consumed = pending.pop(fut)
                    total.merge(fut.result())
                    report_progress(consumed)
                return not (cancel and cancel.is_set())

            for lines, consumed in _chunks(path, chunk_lines, cols, dialect, now):
                if cancel and cancel.is_set():
                    break
                pending[pool.submit(analyze_chunk, lines, policy, banned, profiles)] = consumed
                while len(pending) >= workers * 2:  # keep memory bounded
                    if not collect(block=True):
                        break
                collect(block=False)
            else:
                while pending and collect(block=True):
                    pass
            if cancel and cancel.is_set():
                pool.shutdown(wait=True, cancel_futures=True)  # drop queued chunks
                return None

    policy_result = None
    if policy is not None:
        policy_result = {
            "key": policy.key, "passed": total.policy_passed, "failed": total.policy_failed,
            "reasons": dict(total.policy_reasons),
        }
    return report.aggregate_counts(total.n, total.labels, total.kinds, total.bits, total.length,
                                   total.reuse.summary(), policy_result, total.worst.summary(),
                                   total.stale, total.usernames.summary())


__all__ = ["audit_file", "default_workers", "NoPasswordColumn"]
