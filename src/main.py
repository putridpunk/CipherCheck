"""CipherCheck command-line entry point.  Run:  python -m src.main"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from . import __version__, banned, config_file, hashes, history, policy_library, report
from . import secure_delete as secure_delete_mod
from .analyzer import analyze
from .audit import NoPasswordColumn, audit_file
from .friendly import generate_passphrase
from .i18n import LANGUAGES
from .policy import PRESETS as POLICY_PRESETS
from .policy import generate_bulk, generate_compliant, load_file as load_policy_file
from .profile import load_profiles_file


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ciphercheck",
        description="Local, offline password security auditor. "
                    "With no input option you are prompted (input is hidden).")
    src = p.add_mutually_exclusive_group()
    src.add_argument("-p", "--password",
                     help="password to audit (INSECURE: visible in shell history / process list)")
    src.add_argument("--stdin", action="store_true", help="read one password from standard input")
    src.add_argument("-f", "--file", type=Path,
                     help="batch mode: audit one password per line (use synthetic data) "
                          "and print aggregate statistics only")
    src.add_argument("--hash", metavar="HASH",
                     help="identify a hash format and explain its security properties (no cracking)")
    src.add_argument("--passphrase", nargs="?", const=5, type=int, metavar="WORDS",
                     help="print a random passphrase of WORDS words (default 5) and exit")
    src.add_argument("--check-update", action="store_true",
                     help="check GitHub for a newer release and exit (contacts github.com; "
                          "only when you pass this flag)")
    src.add_argument("--generate-for-policy", metavar="NAME",
                     help="print a freshly generated password that satisfies a named policy "
                          f"({', '.join(sorted(POLICY_PRESETS))}) and exit; use with --policy-file "
                          "for a custom one")
    src.add_argument("--generate-bulk", type=int, metavar="N",
                     help="print N freshly generated passwords (one per line) that satisfy "
                          "-P/--policy-file (or 'strong' if neither is given), for provisioning "
                          "several new accounts at once; add -r PATH for a ready-to-fill-in CSV")
    src.add_argument("--save-policy", metavar="NAME",
                     help="save --policy-file's policy under NAME in a small local library, "
                          "so -P NAME then works anywhere without the file, and exit")
    src.add_argument("--list-policies", action="store_true",
                     help="print the names of your saved custom policies and exit")
    src.add_argument("--delete-policy", metavar="NAME",
                     help="remove NAME from your saved custom policies and exit")
    p.add_argument("--lang", choices=sorted(LANGUAGES), metavar="CODE",
                   help="plain-language output in this language instead of the technical English "
                        f"report ({', '.join(sorted(LANGUAGES))}); also applies to TXT reports")
    p.add_argument("-j", "--jobs", type=int, metavar="N",
                   help="batch mode: worker processes (default: automatic, up to 8; 1 = single process)")
    p.add_argument("--profile", metavar="TEXT",
                   help="personal information to flag if found in the password (your name, a "
                        "birth date, a pet's name, ...; comma-separated, kept only in memory)")
    p.add_argument("--profiles-file", type=Path, metavar="PATH",
                   help="batch mode: a JSON file mapping each account/site label (from the CSV's "
                        "site/account column) to that one account's own personal terms")
    p.add_argument("--banned-words-file", type=Path, metavar="PATH",
                   help="flag these organisation-specific words/phrases (your company's name, "
                        "products, ...; one per line) wherever they appear in a password")
    pol = p.add_mutually_exclusive_group()
    pol.add_argument("-P", "--policy", metavar="NAME",
                     help="batch mode: check each password against a named policy - a preset "
                          f"({', '.join(sorted(POLICY_PRESETS))}) or one you saved with "
                          "--save-policy - and report pass/fail counts")
    pol.add_argument("--policy-file", type=Path, metavar="PATH",
                     help="batch mode (or with --generate-for-policy/--generate-bulk/--save-policy): "
                          "a custom policy as a small JSON file (see README) instead of a named preset")
    p.add_argument("--compare-with", type=Path, metavar="PATH", dest="compare_with",
                   help="batch mode: audit this file too and report whether -f's file is "
                        "better or worse (e.g. before/after a password reset)")
    p.add_argument("--remediation", type=Path, metavar="PATH",
                   help="batch mode: write a CSV with a freshly generated, policy-compliant "
                        "replacement password for each weakest labelled entry (needs a CSV with "
                        "a site/account column; uses -P/--policy-file, or 'strong' if neither is given)")
    p.add_argument("--delete-source", action="store_true",
                   help="batch mode: after a successful audit, overwrite -f's file with random "
                        "bytes and delete it (best-effort; irreversible - only pass this if you "
                        "mean it, e.g. a password-manager export you no longer need on disk)")
    p.add_argument("--fail-under-grade", metavar="LETTER", choices=list("ABCDF"),
                   help="batch mode: exit with status 1 (after everything else runs) if the "
                        "audit's grade is below LETTER - for gating a CI pipeline on it")
    p.add_argument("--fail-if-policy-fails", action="store_true",
                   help="batch mode: exit with status 1 (after everything else runs) if "
                        "-P/--policy-file found any failing password - for gating a CI pipeline")
    p.add_argument("-r", "--report", type=Path, metavar="PATH", help="write a report to PATH")
    p.add_argument("--format", choices=sorted(set(report.RENDERERS) | set(report.AGG_RENDERERS)),
                   help="report format (default: from extension)")
    p.add_argument("-q", "--quiet", action="store_true", help="do not print the report to the terminal")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _resolve_policy(args: argparse.Namespace):
    """The Policy to use, from -P/--policy (a preset or a saved custom one) or
    --policy-file, or None if none of those was given."""
    if args.policy_file:
        return load_policy_file(args.policy_file)
    if args.policy:
        if args.policy in POLICY_PRESETS:
            return POLICY_PRESETS[args.policy]
        saved = policy_library.get(args.policy)
        if saved is not None:
            return saved
        raise ValueError(f"unknown policy {args.policy!r} (use one of "
                         f"{', '.join(sorted(POLICY_PRESETS) + policy_library.names())})")
    return None


def _batch(path: Path, args: argparse.Namespace) -> int:
    show = sys.stderr.isatty() and not args.quiet
    try:
        policy = _resolve_policy(args)
        banned_words = banned.load_file(args.banned_words_file) if args.banned_words_file else None
        profiles = load_profiles_file(args.profiles_file) if args.profiles_file else None
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.fail_if_policy_fails and policy is None:
        print("warning: --fail-if-policy-fails has no effect without -P/--policy-file.",
              file=sys.stderr)

    def progress(lines: int, fraction: float) -> None:
        if show:
            print(f"\rAnalysing... {lines:,} passwords ({100 * fraction:.0f}%)", end="", file=sys.stderr, flush=True)

    try:
        agg = audit_file(path, workers=args.jobs, progress=progress, policy=policy,
                         banned=banned_words, profiles=profiles)
    except NoPasswordColumn as exc:
        print(f"error: {path}: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read {path}: {exc}", file=sys.stderr)
        return 2
    if show:
        print("\r" + " " * 60 + "\r", end="", file=sys.stderr)
    assert agg is not None  # only None when cancelled, and nothing cancels the CLI
    history.record(agg["total"], agg["average_estimated_bits"], report.weak_percent(agg))
    if not args.quiet:
        print(report.aggregate_friendly(agg, args.lang) if args.lang else report.aggregate_text(agg))
    if args.compare_with:
        try:
            old_agg = audit_file(args.compare_with, workers=args.jobs, policy=policy,
                                 banned=banned_words, profiles=profiles)
        except NoPasswordColumn as exc:
            print(f"error: {args.compare_with}: {exc}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"error: cannot read {args.compare_with}: {exc}", file=sys.stderr)
            return 2
        assert old_agg is not None
        if not args.quiet:
            print(report.compare_text(old_agg, agg))
    if args.remediation:
        if not agg.get("worst_entries"):
            print("warning: no weak, labelled entries to list (the file needs a site/account "
                  "column with at least one weak password); nothing written.", file=sys.stderr)
        else:
            rem_policy = policy or POLICY_PRESETS["strong"]
            try:
                args.remediation.write_text(report.remediation_csv(agg, rem_policy), encoding="utf-8")
            except OSError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            print(f"Remediation list written to {args.remediation}")
    if args.report:
        try:
            out = report.write_aggregate(agg, args.report, args.format, args.lang)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"Report written to {out}")
    if args.delete_source:
        try:
            secure_delete_mod.secure_delete(path)
        except OSError as exc:
            print(f"error: could not delete {path}: {exc}", file=sys.stderr)
            return 2
        print(f"Deleted (overwritten first): {path}")
    # Gates run last, after every report/export above has already happened, so a CI
    # pipeline failing the build still gets the full audit output and files it asked for.
    if args.fail_under_grade and not report.grade_at_least(agg, args.fail_under_grade):
        print(f"error: grade {agg['grade']} is below the required {args.fail_under_grade}", file=sys.stderr)
        return 1
    if args.fail_if_policy_fails and agg.get("policy", {}).get("failed"):
        print(f"error: {agg['policy']['failed']} password(s) failed the policy", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # non-Latin scripts on Windows consoles
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            try:
                reconfigure(encoding="utf-8")
            except ValueError:
                pass
    args = build_parser().parse_args(argv)
    config_file.apply(args, config_file.load())

    if args.list_policies:
        saved = policy_library.names()
        if saved:
            print("\n".join(saved))
        else:
            print("No custom policies saved yet (see --save-policy).", file=sys.stderr)
        return 0

    if args.delete_policy is not None:
        if policy_library.delete(args.delete_policy):
            print(f"Deleted saved policy {args.delete_policy!r}.")
            return 0
        print(f"error: no saved policy named {args.delete_policy!r}", file=sys.stderr)
        return 2

    if args.save_policy is not None:
        if not args.policy_file:
            print("error: --save-policy needs --policy-file (the policy to save)", file=sys.stderr)
            return 2
        try:
            policy = load_policy_file(args.policy_file)
        except (OSError, ValueError) as exc:
            print(f"error: could not read the policy file: {exc}", file=sys.stderr)
            return 2
        if not policy_library.save(args.save_policy, policy):
            print("error: could not write to your local policy library", file=sys.stderr)
            return 2
        print(f"Saved policy {args.save_policy!r}; use it with -P {args.save_policy}.")
        return 0

    if args.passphrase is not None:
        if not 3 <= args.passphrase <= 12:
            print("error: --passphrase takes between 3 and 12 words", file=sys.stderr)
            return 2
        print(generate_passphrase(args.passphrase))
        return 0

    if args.hash is not None:
        print(hashes.to_text(args.hash, args.lang or "en"))
        return 0

    if args.generate_for_policy is not None:
        if args.policy_file:
            try:
                policy = load_policy_file(args.policy_file)
            except (OSError, ValueError) as exc:
                print(f"error: could not read the policy file: {exc}", file=sys.stderr)
                return 2
        elif args.generate_for_policy in POLICY_PRESETS:
            policy = POLICY_PRESETS[args.generate_for_policy]
        else:
            print(f"error: unknown policy {args.generate_for_policy!r} "
                  f"(use one of {', '.join(sorted(POLICY_PRESETS))}, or --policy-file)", file=sys.stderr)
            return 2
        print(generate_compliant(policy))
        return 0

    if args.generate_bulk is not None:
        if not 1 <= args.generate_bulk <= 1000:
            print("error: --generate-bulk takes a count between 1 and 1000", file=sys.stderr)
            return 2
        try:
            policy = _resolve_policy(args) or POLICY_PRESETS["strong"]
        except (OSError, ValueError) as exc:
            print(f"error: could not read the policy file: {exc}", file=sys.stderr)
            return 2
        passwords = generate_bulk(policy, args.generate_bulk)
        if not args.quiet:
            print("\n".join(passwords))
        if args.report:
            try:
                args.report.write_text(report.bulk_passwords_csv(passwords), encoding="utf-8")
            except OSError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            print(f"Report written to {args.report}", file=sys.stderr if args.quiet else sys.stdout)
        return 0

    if args.check_update:
        from . import update_check
        try:
            update_result = update_check.check_for_update()
        except update_check.UpdateCheckError as exc:
            print(f"error: could not check for updates: {exc}", file=sys.stderr)
            return 2
        if update_result is None:
            print(f"CipherCheck {__version__} is up to date.")
        else:
            version, url = update_result
            print(f"A newer version is available: v{version}\n{url}")
        return 0

    if args.file:
        return _batch(args.file, args)

    profile = [t for t in args.profile.split(",") if t.strip()] if args.profile else None
    if args.banned_words_file:
        try:
            banned_words = banned.load_file(args.banned_words_file)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        banned_words = None

    if args.password is not None:
        print("warning: passwords passed on the command line may be stored in shell history.",
              file=sys.stderr)
        password = args.password
    elif args.stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        try:
            password = getpass.getpass("Password to audit (hidden): ")
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            return 130

    result = analyze(password, profile=profile, banned=banned_words)
    if not args.quiet:
        print(report.to_friendly_text(result, args.lang) if args.lang else report.to_text(result))
    if args.report:
        try:
            out = report.write_report(result, args.report, args.format, args.lang)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"Report written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
