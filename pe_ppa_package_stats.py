#!/usr/bin/env python3
"""
pe_ppa_package_stats.py - count source packages across Launchpad PPAs.

For each PPA it counts the UNIQUE source packages, collapsing duplicate
versions/series, EXCLUDING kernel-related packages (names matching "linux*" or
"flash-kernel*"), SKIPPING archived PPAs, and supporting PRIVATE PPAs through
authenticated (OAuth) access as a given Launchpad user.

It prints summary tables and (by default) writes timestamped files per scan:
  - pe-ppa-package-details_YYYYMMDD_HH:MM:SS.csv : detailed row-per-package CSV
  - pe-ppa-package-meta_YYYYMMDD_HH:MM:SS.json   : scan metadata (source tier, coverage, version)
  - pe-ppa-package-archive_YYYYMMDD_HH:MM:SS.json: multi-series archive snapshot
                                                   (only when the primary API captured it)
  - pe-ppa-package-counts_YYYYMMDD_HH:MM:SS.txt  : full text report + per-PPA package lists

The PPA list analyzed is read from ppas.conf (next to this script, one
"owner/archive" per line, '#' comments allowed) unless --ppas is given.

Which PPAs belong in that list: take them from the maintained PPA overview
document (Canonical; opens with your work account):
  https://docs.google.com/document/d/1l-8axM_-HKXEO3h86P1V3bcTbeId-Wu9J-uak8VCZn8
Copy the "owner/archive" pairs from there into ppas.conf. The script cannot
read that document itself (it is not publicly accessible), so keep ppas.conf
in sync with it by hand.

Examples:
  ./pe_ppa_package_stats.py <user>
  ./pe_ppa_package_stats.py --anonymous -a
  ./pe_ppa_package_stats.py --anonymous -s                   # scan phase only
  ./pe_ppa_package_stats.py -r                               # report phase (status as of today)
  ./pe_ppa_package_stats.py -r=20260101                      # historical report (status as of 2026-01-01)
  ./pe_ppa_package_stats.py --lastyear                       # last 4 quarters trend
  ./pe_ppa_package_stats.py --lastyear -icq                  # ...plus the current, ongoing quarter
  ./pe_ppa_package_stats.py --last-n-quarters 8              # last 8 quarters trend
  ./pe_ppa_package_stats.py -r=20260101 --json               # historical report as JSON
  ./pe_ppa_package_stats.py -t -r                            # test mode: report using local CSV
  ./pe_ppa_package_stats.py <user> --extra-ppas=ubuntu-xilinx/kria

Exit status: 0 = success, 1 = nothing could be analyzed, 2 = finished but one
or more PPAs were skipped/failed (other than being archived).

Requires: python3 and launchpadlib  (pip install -r requirements.txt)
"""
# Help text and report literals are intentionally kept on single lines for
# readability, so line-too-long is accepted here (the one agreed exception).
# pylint: disable=line-too-long
import argparse
from collections import namedtuple
import concurrent.futures
import csv
from datetime import datetime
import functools
import glob
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request

try:
    from launchpadlib.launchpad import Launchpad
    from launchpadlib.credentials import Credentials
except ImportError as _exc:  # pragma: no cover - only hit without the dependency
    raise SystemExit(
        "ERROR: launchpadlib is not installed. "
        "Install it with:  pip install launchpadlib"
    ) from _exc

PPA_CONFIG_NAME = "ppas.conf"
# Maintained overview of the PPAs that belong in ppas.conf. Not machine-readable
# (the document needs a work account), so it is synced into ppas.conf by hand.
PPA_OVERVIEW_URL = "https://docs.google.com/document/d/1l-8axM_-HKXEO3h86P1V3bcTbeId-Wu9J-uak8VCZn8"
KERNEL_RE = re.compile(r'^(linux($|-)|flash-kernel($|-))')
BORDERLINE_RE = re.compile(r'(-modules$|^nvidia-graphics-drivers)')

# Debian/Ubuntu "real" pre-release markers that happen to look like a PPA
# rebuild suffix (identifier directly followed by digits) but are not one:
# e.g. "2.0~rc1", "2.0~beta2". These are excluded so PPA_SUFFIX_RE only
# matches genuine PPA-build markers such as "~ppa3" or "~rtxspark2".
_NON_PPA_TILDE_MARKERS = r'(?:rc|beta|alpha|pre|dev|git|bzr|svn|exp|dfsg|daily|nightly)'

# Matches a trailing chain of PPA rebuild-suffix markers that Launchpad/dput
# tooling appends to mark a package as a PPA-specific rebuild rather than part
# of its "real" upstream/Debian version, e.g.:
#   1.2.3-1~ppa3            (generic "~ppaN" marker)
#   1.2.3-1~rtxspark2        (archive-specific "~<name>N" marker)
#   1.2.3-1-ppa3             (hyphen variant of the generic marker)
#   1.2.3-1~rtxspark2~jammy1 (chained: rebuild marker + series marker)
# These are stripped before comparing a PPA package's version against the
# Ubuntu archive's, so a same-content rebuild doesn't look "newer".
#
# This is deliberately narrower than "any ~word+digits": it must follow a
# literal '~' (never bare "ubuntuN"/"buildN"/"maysyncN"/"willsyncN", which are
# glued directly with no separator), it allows no '.' (so dotted per-release/
# SRU markers like "~22.04.1" or "~ubuntu0.22.04.1" are never touched), and it
# excludes known pre-release/git-snapshot markers via _NON_PPA_TILDE_MARKERS
# (e.g. "~pre1", "~rc1", "~git20260716.cab005e"). Verified against every
# version string in Ubuntu's official version-string-format reference:
# https://ubuntu.com/project/docs/how-ubuntu-is-made/concepts/version-strings/
# (see StripPpaSuffixTests.test_leaves_official_ubuntu_examples_alone).
PPA_SUFFIX_RE = re.compile(
    r'(?:~(?!' + _NON_PPA_TILDE_MARKERS + r'(?:\d*$|\d*[.~+-]))[A-Za-z][A-Za-z0-9]*\d+'
    r'|-ppa\d+)+$',
    re.IGNORECASE)


def strip_ppa_suffix(version):
    """Strip a trailing PPA rebuild-suffix marker from *version* (see PPA_SUFFIX_RE).

    Used only for version *comparison*; the raw version string is still what
    gets displayed/stored everywhere else.
    """
    return PPA_SUFFIX_RE.sub('', version)


@functools.lru_cache(maxsize=None)
def _backport_marker_re(markers):
    """Compile a regex for a trailing '~<YY.MM>' / '~<YY.MM>.N' backport marker.

    *markers* is a tuple of release versions such as ("26.04", "27.04"). An
    empty tuple yields None (nothing to strip).
    """
    if not markers:
        return None
    alternatives = "|".join(re.escape(m) for m in markers)
    return re.compile(r'~(?:' + alternatives + r')(?:\.\d+)*$')


def normalize_version(version, markers=()):
    """Return *version* reduced to what matters when comparing against the archive.

    Strips, repeatedly until nothing changes:
      * a trailing PPA rebuild suffix ("~ppa3", "~rtxspark2", "-ppa3"; PPA_SUFFIX_RE)
      * a trailing Ubuntu backport marker "~YY.MM" / "~YY.MM.N" (e.g. "~26.04.1"),
        but ONLY for the release versions listed in *markers* - i.e. the series
        the comparison is actually made against (see series_versions()). A
        marker for any other release (say "~22.04.1" when comparing against
        26.04) is real version content and is left untouched.
    Used only for comparison; the raw version string is what gets displayed/stored.
    """
    backport_re = _backport_marker_re(tuple(markers))
    previous = None
    while previous != version:
        previous = version
        version = PPA_SUFFIX_RE.sub('', version)
        if backport_re:
            version = backport_re.sub('', version)
    return version


APP_NAME = "pe-ppa-package-stats"
TOOL_VERSION = "0.5.2"
CSV_DETAILS_NAME = "pe-ppa-package-details_{timestamp}.csv"
META_NAME = "pe-ppa-package-meta_{timestamp}.json"
ARCHIVE_NAME = "pe-ppa-package-archive_{timestamp}.json"
TXT_NAME = "pe-ppa-package-counts_{timestamp}.txt"
REPORT_CSV_NAME = "pe-ppa-package-report_{timestamp}.csv"
QUARTERS_CSV_NAME = "pe-ppa-package-report_lastquarters.csv"

# Network calls (archive lookup, published-sources fetch) are retried this
# many times with exponential backoff (RETRY_BASE_DELAY, doubling each time)
# before a PPA is given up on as failed.
RETRY_ATTEMPTS = 3
RETRY_BASE_DELAY = 1.0

# Timeout for each per-package Ubuntu-archive query to the Launchpad REST API.
REST_QUERY_TIMEOUT = 20

# Cohesive carrier for Ubuntu-availability data passed into the report phase:
#   info        - per-package availability dict (in-memory scans; None for CSV)
#   archive     - multi-series archive snapshot {pkg: {series: {version, date}}}
#   series_seen - list of series captured in the archive snapshot
#   scan_series - the development series active when the scan ran
#   lts_series  - the latest-LTS series to fall back to when a package isn't in
#                 the target/devel series (None disables the fallback)
#   report_args - the parsed CLI args of a report run, so the report CSV can honor
#                 --outdir / --no-files (None when not reporting from the CLI)
UbuntuData = namedtuple("UbuntuData", ["info", "archive", "series_seen", "scan_series", "lts_series",
                                      "report_args"])
UbuntuData.__new__.__defaults__ = (None, None, (), None, None, None)


def get_output_filenames(now=None):
    """Return (csv_details, meta_json, archive_json, txt) filenames (timestamped)."""
    if now is None:
        now = datetime.now()
    ts = now.strftime("%Y%m%d_%H:%M:%S")
    return (
        CSV_DETAILS_NAME.format(timestamp=ts),
        META_NAME.format(timestamp=ts),
        ARCHIVE_NAME.format(timestamp=ts),
        TXT_NAME.format(timestamp=ts),
    )

EXIT_OK = 0
EXIT_NO_RESULTS = 1
EXIT_PARTIAL = 2

LOG = logging.getLogger(APP_NAME)


class _PlainFormatter(logging.Formatter):
    """INFO messages print as-is; WARNING+ get a "LEVEL: " prefix."""

    def format(self, record):
        message = record.getMessage()
        if record.levelno == logging.INFO:
            return message
        return f"{record.levelname}: {message}"


def configure_logging(quiet=False, verbose=False):
    """Set up LOG to write to stderr at the level implied by the CLI flags."""
    level = logging.DEBUG if verbose else logging.WARNING if quiet else logging.INFO
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_PlainFormatter())
    LOG.handlers[:] = [handler]
    LOG.propagate = False
    LOG.setLevel(level)


def default_ppa_config_path():
    """Return the default ppas.conf path, next to this script."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), PPA_CONFIG_NAME)


def load_ppa_list(path):
    """Read PPA specs (one per line) from a plain-text config file.

    Blank lines and anything from '#' onward are ignored. Raises OSError if
    *path* cannot be read.
    """
    with open(path, encoding="utf-8") as fh:
        lines = fh.readlines()
    specs = []
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if line:
            specs.append(line)
    return specs


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
def _ppa_list_epilog(default_ppas_file):
    """Build the epilog line(s) describing the ppas.conf-backed PPA list."""
    header = (f"PPA list (read from {default_ppas_file} when --ppas is not given; "
              "override the file with --ppas-file).\n"
              f"Keep it in sync with the PPA overview document:\n  {PPA_OVERVIEW_URL}")
    try:
        ppa_list = load_ppa_list(default_ppas_file)
    except OSError as exc:
        return f"{header}\n  <could not read {default_ppas_file}: {exc}>"
    return header + "\n  " + "\n  ".join(ppa_list)


def parse_args(argv):
    """Parse the command-line arguments in *argv* and return the namespace."""
    default_ppas_file = default_ppa_config_path()
    epilog = _ppa_list_epilog(default_ppas_file)
    p = argparse.ArgumentParser(
        prog="pe_ppa_package_stats.py",
        add_help=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=__doc__,
        epilog=epilog,
    )
    p.add_argument("-h", "--help", "-?", action="help",
                   help="show this help message and exit")
    p.add_argument("lp_user", nargs="?", metavar="LP_USER",
                   help="Launchpad user to authenticate as (required to read "
                        "private PPAs). Omit only together with --anonymous.")
    p.add_argument("--ppas", metavar="owner/archive,...",
                   help="comma-separated list of PPAs to analyze, overriding the "
                        f"list in {PPA_CONFIG_NAME}. Accepts 'owner/archive' or "
                        "full launchpad.net PPA URLs.")
    p.add_argument("--extra-ppas", metavar="owner/archive,...",
                   help="comma-separated PPAs to add on top of the list in use "
                        "(the ppas.conf list, or --ppas if given)")
    p.add_argument("--ppas-file", default=default_ppas_file, metavar="PATH",
                   help="plain-text PPA list to use instead of --ppas "
                        f"(default: {default_ppas_file})")
    p.add_argument("--anonymous", action="store_true",
                   help="query anonymously (public PPAs only; private skipped)")
    p.add_argument("--outdir", default=".", metavar="DIR",
                   help="directory for the output files (default: current dir)")
    p.add_argument("--no-files", action="store_true",
                   help="only print the table; do not write the csv/txt files")
    p.add_argument("--global-unique", action="store_true",
                   help="also print the count of packages unique across ALL PPAs "
                        "(the TOTAL row is additive and double-counts shared packages)")
    p.add_argument("--json", action="store_true",
                   help="print results as a JSON document to stdout instead of the "
                        "table (csv/txt files are still written unless --no-files)")
    p.add_argument("--include-archived", action="store_true",
                   help="also include PPAs whose display name says '(archived)'")
    p.add_argument("--ubuntu-series", default=None, metavar="SERIES",
                   help="Ubuntu release series to check package availability against "
                        "(default: automatically determined for the report date)")
    p.add_argument("--no-ubuntu-check", action="store_true",
                   help="skip checking package availability in the Ubuntu archive")
    p.add_argument("--lts-series", default=None, metavar="SERIES",
                   help="Ubuntu LTS release series to fall back to when a package "
                        "isn't in --ubuntu-series (default: automatically determined "
                        "for the report date, e.g. resolute)")
    p.add_argument("--no-lts-fallback", action="store_true",
                   help="only check --ubuntu-series; don't fall back to the latest "
                        "LTS for packages not found there")
    p.add_argument("-s", "-S", "--scan", action="store_true",
                   help="run scan phase: query PPAs and write timestamped data files")
    p.add_argument("-r", "-R", "--report", nargs="?", const="today", metavar="YYYYMMDD",
                   help="run report phase: calculate and print statistics as of today, "
                        "or as of target date YYYYMMDD (e.g. -r=20260101); automatically "
                        "uses the Ubuntu release in active development on that date "
                        "unless --ubuntu-series is specified")
    p.add_argument("-a", "-A", "--all", action="store_true",
                   help="run scan phase followed by report phase (default behavior)")
    p.add_argument("--lastyear", "--last-year", action="store_true",
                   help="run quarterly reporting for the last 4 consecutive quarters "
                        "(shorthand for --last-n-quarters 4)")
    p.add_argument("--last-n-quarters", type=int, default=None, metavar="N",
                   help="run quarterly reporting for the last N consecutive quarters")
    p.add_argument("-icq", "--include-current-quarter", action="store_true",
                   help="add one extra row for the current, ongoing quarter (not yet "
                        "complete) on top of --lastyear/--last-year or "
                        "--last-n-quarters, e.g. if today is Dec 3rd that row covers "
                        "Oct 1st - Dec 3rd; labeled '[YYYYQN]' to mark it as in-progress")
    p.add_argument("-t", "--test", action="store_true",
                   help="test mode: reuse local scan CSV data instead of querying Launchpad")
    p.add_argument("--credentials-file", metavar="PATH",
                   help="where to cache/load the OAuth token (default: "
                        "~/.cache/pe-ppa-package-stats/credentials-<user>.txt)")
    p.add_argument("--service-root", default="production", metavar="ROOT",
                   help="Launchpad service root (default: production)")
    p.add_argument("--quiet", action="store_true",
                   help="only log warnings/errors (suppress per-PPA progress)")
    p.add_argument("--verbose", action="store_true",
                   help="log extra detail (e.g. retried network calls)")
    args = p.parse_args(argv)

    if args.report and str(args.report).lower() in ("lastyear", "last-year"):
        args.lastyear = True

    if args.last_n_quarters is not None and args.last_n_quarters < 1:
        p.error("--last-n-quarters must be >= 1")
    if args.last_n_quarters is not None:
        args.lastyear = True

    # --include-current-quarter implies quarterly mode (defaulting to the last
    # 4 complete quarters) if neither --lastyear nor --last-n-quarters was given.
    if args.include_current_quarter and not args.lastyear:
        args.lastyear = True

    # Effective number of quarters for the quarterly report (default 4).
    args.quarters_n = args.last_n_quarters if args.last_n_quarters is not None else 4

    if args.lastyear and not args.report:
        args.report = "lastyear"

    if not args.scan and not args.report and not args.all:
        args.all = True
        args.report = "today"

    if (args.scan or args.all) and not args.test and not args.anonymous and not args.lp_user:
        p.error("provide LP_USER (a Launchpad username) or use --anonymous")
    if args.anonymous and args.lp_user:
        p.error("LP_USER and --anonymous are mutually exclusive")
    if args.quiet and args.verbose:
        p.error("--quiet and --verbose are mutually exclusive")
    return args


def normalize_ppa(spec):
    """Accept owner/archive, ~owner/archive, reference or full URL -> owner/archive."""
    s = spec.strip()
    m = re.search(r'~([^/]+)/\+archive/ubuntu/([^/?#]+)', s)      # full URL
    if m:
        return f"{m.group(1)}/{m.group(2)}"
    s = s.lstrip("~")
    m = re.match(r'^([^/]+)/ubuntu/([^/]+)$', s)                  # reference form
    if m:
        return f"{m.group(1)}/{m.group(2)}"
    m = re.match(r'^([^/]+)/([^/]+)$', s)                         # owner/archive
    if m:
        return f"{m.group(1)}/{m.group(2)}"
    raise ValueError(f"cannot parse PPA spec {spec!r} (expected owner/archive)")


# ---------------------------------------------------------------------------
# Launchpad login
# ---------------------------------------------------------------------------
def _cache_base():
    """Return (creating it if needed) the base cache directory for this tool."""
    base = os.path.expanduser("~/.cache/pe-ppa-package-stats")
    os.makedirs(base, exist_ok=True)
    return base


def login(args):
    """Log in to Launchpad and return an API handle.

    Logs in anonymously when --anonymous is set; otherwise loads cached OAuth
    credentials for args.lp_user (prompting for browser authorization the first
    time), then verifies and reports the authenticated identity.
    """
    if args.anonymous:
        LOG.info("Logging in anonymously (public PPAs only)...")
        return Launchpad.login_anonymously(
            APP_NAME, service_root=args.service_root,
            launchpadlib_dir=_cache_base(), version="devel")

    cred_path = args.credentials_file or os.path.join(
        _cache_base(), f"credentials-{args.lp_user}.txt")

    if os.path.exists(cred_path):
        LOG.info("Using cached Launchpad credentials: %s", cred_path)
        creds = Credentials.load_from_path(cred_path)
    else:
        creds = Credentials(f"{APP_NAME} ({args.lp_user})")
        url = creds.get_request_token(web_root=args.service_root)
        if "allow_permission" not in url:
            url += "&allow_permission=READ_PRIVATE"
        sys.stderr.write(
            "\n=== Launchpad authorization required ===\n"
            f"1. Log in to launchpad.net as '{args.lp_user}'.\n"
            "2. Open this URL in your browser and click 'Authorize' (read-only access):\n\n"
            f"   {url}\n\n"
            "3. Waiting for browser authorization...\n")
        authorized = False
        for _ in range(60):
            try:
                creds.exchange_request_token_for_access_token(web_root=args.service_root)
                authorized = True
                break
            except Exception:  # pylint: disable=broad-exception-caught
                time.sleep(2)

        if not authorized:
            sys.exit("\nERROR: Launchpad authorization timed out. Please run again and approve the URL.")

        os.makedirs(os.path.dirname(cred_path), exist_ok=True)
        creds.save_to_path(cred_path)
        os.chmod(cred_path, 0o600)
        LOG.info("Saved credentials to %s (chmod 600)", cred_path)

    cache = os.path.join(_cache_base(), "http-cache")
    lp = Launchpad(creds, None, None, service_root=args.service_root,
                   version="devel", cache=cache)
    try:
        who = lp.me.name
        if who != args.lp_user:
            LOG.warning("token belongs to '%s', not '%s'. Continuing anyway.",
                        who, args.lp_user)
        else:
            LOG.info("Authenticated as '%s'.", who)
    # Identity check is best-effort; any failure must not abort the run.
    except Exception as exc:  # pylint: disable=broad-exception-caught
        LOG.warning("could not verify identity: %s", exc)
    return lp


# ---------------------------------------------------------------------------
# Network retry helper
# ---------------------------------------------------------------------------
def with_retries(func, description, attempts=RETRY_ATTEMPTS, base_delay=RETRY_BASE_DELAY):
    """Call *func* (a no-arg callable), retrying on exception with backoff.

    Retries up to *attempts* times total, doubling *base_delay* each time,
    logging a warning before each retry. Re-raises the last exception if
    every attempt fails.
    """
    for attempt in range(1, attempts + 1):
        try:
            return func()
        except Exception as exc:  # pylint: disable=broad-exception-caught
            if attempt == attempts:
                raise
            delay = base_delay * (2 ** (attempt - 1))
            LOG.warning("%s: attempt %d/%d failed (%s); retrying in %.0fs...",
                        description, attempt, attempts, exc, delay)
            time.sleep(delay)
    raise AssertionError("unreachable")  # pragma: no cover


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------
def format_date(val):
    """Format an ISO date string or datetime object as 'YYYY-MM-DD HH:MM:SS'."""
    if not val or str(val).strip().lower() in ("none", "n/a", ""):
        return "none"
    s = str(val).strip()
    s = s.replace("T", " ")
    if "." in s:
        s = s.split(".", maxsplit=1)[0]
    if "+" in s:
        s = s.split("+", maxsplit=1)[0]
    return s.strip()


def _analyze_one(lp, spec, include_archived):
    """Analyze a single PPA.

    Returns (result, skip_reason) with exactly one of the two set: *result* is
    the per-PPA dict on success, otherwise *skip_reason* explains why the PPA
    was skipped.
    """
    owner, archive = spec.split("/", 1)
    ref = f"~{owner}/ubuntu/{archive}"
    try:
        arch = with_retries(lambda: lp.archives.getByReference(reference=ref),
                             f"{spec}: lookup")
    # Network/API lookups can raise many unrelated error types; skip on any.
    except Exception as exc:  # pylint: disable=broad-exception-caught
        LOG.warning("%s: lookup failed: %s", spec, exc)
        return None, f"lookup failed: {exc}"
    if arch is None:
        LOG.warning("%s: not found or no access; skipping", spec)
        return None, "not found or no access"
    try:
        display = arch.displayname or ""
        archived = "(archived)" in display.lower()
        private = bool(arch.private)
        if archived and not include_archived:
            LOG.info("SKIP (archived): %s", spec)
            return None, "archived"
        pubs = with_retries(lambda: arch.getPublishedSources(status="Published"),
                             f"{spec}: fetch")
        versions = {}
        dates = {}
        for p in pubs:
            name = p.source_package_name
            ver = getattr(p, "source_package_version", "unknown")
            d_pub = getattr(p, "date_published", None) or getattr(p, "date_created", None)
            versions[name] = ver
            dates[name] = format_date(d_pub)
        names = sorted(versions.keys())
    # Network/API fetch can raise many unrelated error types; skip on any.
    except Exception as exc:  # pylint: disable=broad-exception-caught
        LOG.warning("%s: fetch failed: %s", spec, exc)
        return None, f"fetch failed: {exc}"

    kernel = [n for n in names if KERNEL_RE.match(n)]
    nonkernel = [n for n in names if not KERNEL_RE.match(n)]
    label = spec
    if archived:
        label += " (archived)"
    elif private:
        label += " (private)"
    LOG.info("OK %s: non-kernel=%d kernel=%d", spec, len(nonkernel), len(kernel))
    return {
        "spec": spec, "label": label, "private": private, "archived": archived,
        "kernel": kernel, "nonkernel": nonkernel,
        "borderline": [n for n in nonkernel if BORDERLINE_RE.search(n)],
        "versions": versions, "dates": dates,
    }, None


def analyze(lp, specs, include_archived):
    """Fetch each PPA's published sources and split kernel/non-kernel names.

    Returns (results, skipped): *results* is a list of per-PPA dicts and
    *skipped* is a list of (spec, reason) for PPAs that were archived,
    inaccessible, or failed to fetch.
    """
    results, skipped = [], []
    for spec in specs:
        result, reason = _analyze_one(lp, spec, include_archived)
        if result is None:
            skipped.append((spec, reason))
        else:
            results.append(result)
    return results, skipped


def global_unique_counts(results):
    """Return (non_kernel, kernel) package counts deduplicated across all PPAs.

    The summary TOTAL is additive (a package shared by two PPAs is counted in
    each); this collapses those duplicates to count each distinct name once.
    """
    nonkernel, kernel = set(), set()
    for r in results:
        nonkernel.update(r["nonkernel"])
        kernel.update(r["kernel"])
    return len(nonkernel), len(kernel)


def compare_versions(ver_ppa, ver_ubuntu, markers=()):
    """Compare PPA package version vs Ubuntu archive package version.

    Base is always the PPA package:
      returns -1 if PPA version is older than Ubuntu version ("PPA older")
      returns  0 if PPA version is same as Ubuntu version ("PPA same")
      returns  1 if PPA version is newer than Ubuntu version ("PPA newer")
      returns None if package is not in Ubuntu archive ("PPA only")

    Trailing PPA rebuild-suffix markers (see PPA_SUFFIX_RE, e.g. "~ppa3" or
    "~rtxspark2") are ignored for this comparison: a package rebuilt for the
    PPA with no other change should compare as "PPA same", not "PPA newer".
    Likewise a trailing "~YY.MM[.N]" backport marker is ignored for the release
    versions in *markers* (the series being compared against; see
    normalize_version() / series_versions()).
    """
    if not ver_ubuntu or ver_ubuntu in ("none", "N/A"):
        return None
    ver_ppa = normalize_version(ver_ppa, markers)
    ver_ubuntu = normalize_version(ver_ubuntu, markers)
    if ver_ppa == ver_ubuntu:
        return 0

    try:
        import apt_pkg
        apt_pkg.init()
        res = apt_pkg.version_compare(ver_ppa, ver_ubuntu)
        if res < 0:
            return -1
        if res > 0:
            return 1
        return 0
    except (ImportError, AttributeError):
        pass

    def _split_epoch(v):
        if ":" in v:
            ep, rest = v.split(":", 1)
            try:
                return int(ep), rest
            except ValueError:
                pass
        return 0, v

    ep1, rest1 = _split_epoch(ver_ppa)
    ep2, rest2 = _split_epoch(ver_ubuntu)
    if ep1 != ep2:
        return -1 if ep1 < ep2 else 1

    def _tok(s):
        parts = []
        curr = ""
        for c in s:
            if c == "~":
                if curr:
                    parts.append(curr)
                    curr = ""
                parts.append("~")
            elif c.isdigit():
                if curr and not curr.isdigit() and curr != "~":
                    parts.append(curr)
                    curr = ""
                curr += c
            else:
                if curr and curr.isdigit():
                    parts.append(int(curr))
                    curr = ""
                curr += c
        if curr:
            parts.append(int(curr) if curr.isdigit() else curr)
        return parts

    t1, t2_toks = _tok(rest1), _tok(rest2)
    for a, b in zip(t1, t2_toks):
        if a == b:
            continue
        if a == "~":
            return -1
        if b == "~":
            return 1
        if isinstance(a, int) and isinstance(b, int):
            return -1 if a < b else 1
        return -1 if str(a) < str(b) else 1

    if len(t1) != len(t2_toks):
        return -1 if len(t1) < len(t2_toks) else 1
    return 0


def version_rel_str(ver_ppa, ver_ubuntu, markers=()):
    """Return 'PPA older', 'PPA same', 'PPA newer', or 'PPA only'.

    *markers*: release versions (e.g. ("26.04", "27.04")) whose "~YY.MM[.N]"
    backport marker is ignored; see compare_versions().
    """
    rel = compare_versions(ver_ppa, ver_ubuntu, markers)
    if rel is None:
        return "PPA only"
    if rel < 0:
        return "PPA older"
    if rel > 0:
        return "PPA newer"
    return "PPA same"


# ---------------------------------------------------------------------------
# Ubuntu archive check
# ---------------------------------------------------------------------------
def _check_ubuntu_via_launchpadlib(packages, series, lts_series=None, lp=None):  # pylint: disable=unused-argument
    """Check package availability via the Launchpad REST API.

    Resilient by design: each package is queried independently with a few
    retries, and a single slow/failed request never aborts the whole batch
    (that would drop the valuable publication dates for every package). Only if
    a large fraction of queries fail is a RuntimeError raised so the caller can
    fall back to a coarser checker.

    If *lts_series* is given and a package isn't published in *series*, it is
    also checked against *lts_series* (from the same already-fetched response,
    at no extra API cost) before being reported unavailable.

    The *lp* handle is accepted for a consistent interface with the fallback
    checkers but is not needed here (queries go via the public REST API).
    """
    pkg_list = sorted(set(packages))

    def check_one(pkg):
        url = (
            "https://api.launchpad.net/1.0/ubuntu/+archive/primary"
            f"?ws.op=getPublishedSources&exact_match=true&status=Published&source_name={urllib.parse.quote(pkg)}"
        )
        req = urllib.request.Request(url, headers={"User-Agent": APP_NAME})
        last_error = "unknown error"
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=REST_QUERY_TIMEOUT) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                # Capture every series in one pass (no extra API cost): the REST
                # response lists a Published record per series.
                series_map = {}
                for entry in data.get("entries", []):
                    link = entry.get("distro_series_link", "")
                    sname = link.rstrip("/").split("/")[-1] if link else None
                    if not sname or sname in series_map:
                        continue
                    d_pub = entry.get("date_published") or entry.get("date_created")
                    series_map[sname] = {
                        "version": entry.get("source_package_version"),
                        "date": format_date(d_pub),
                    }
                if series in series_map:
                    matched = series
                elif lts_series and lts_series in series_map:
                    matched = lts_series
                else:
                    matched = None
                if matched:
                    info = {
                        "available": True,
                        "version": series_map[matched]["version"],
                        "date_published": series_map[matched]["date"],
                        "component": "main",
                        "matched_series": matched,
                    }
                else:
                    info = {"available": False, "version": None, "date_published": None,
                            "component": None, "matched_series": None}
                return pkg, info, series_map, True
            except Exception as exc:  # pylint: disable=broad-exception-caught
                last_error = _describe_error(exc)
                if attempt < 2:
                    time.sleep(attempt + 1)
        # All attempts failed for this package; keep the reason for diagnostics.
        return pkg, {"available": False, "version": None, "date_published": None,
                     "component": None, "matched_series": None,
                     "error": last_error}, {}, False

    results = {}
    failures = []
    archive_map = {}
    max_workers = min(10, len(pkg_list)) if pkg_list else 1
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        for pkg, info, series_map, ok in ex.map(check_one, pkg_list):
            results[pkg] = info
            if series_map:
                archive_map[pkg] = series_map
            if not ok:
                failures.append(pkg)

    # If too many queries failed the availability data is unreliable; signal the
    # caller to fall back rather than silently reporting packages as unavailable.
    if pkg_list and len(failures) > max(3, len(pkg_list) // 10):
        raise RuntimeError(f"{len(failures)}/{len(pkg_list)} Launchpad REST API queries failed")

    return results, failures, archive_map


def _check_ubuntu_via_rmadison_cli(packages, series):
    """Check package availability via rmadison CLI tool."""
    rmadison_bin = shutil.which("rmadison")
    if not rmadison_bin:
        raise RuntimeError("rmadison CLI binary not found in PATH")

    pkg_list = sorted(set(packages))
    results = {
        pkg: {"available": False, "version": None, "date_published": None,
              "component": None, "matched_series": None}
        for pkg in pkg_list
    }

    cmd = [rmadison_bin, "-u", "ubuntu", "-s", series] + pkg_list
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    if res.returncode != 0 or not res.stdout:
        raise RuntimeError(f"rmadison CLI failed with exit code {res.returncode}")

    for line in res.stdout.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 3:
            pkg_name = parts[0]
            version = parts[1]
            location = parts[2]
            comp = location.split("/", 1)[1] if "/" in location else "main"
            if pkg_name in results:
                results[pkg_name] = {
                    "available": True,
                    "version": version,
                    "date_published": None,
                    "component": comp,
                    "matched_series": series,
                }

    return results


def _check_ubuntu_via_web_madison(packages, series):
    """Check package availability via web madison API."""
    pkg_list = sorted(set(packages))
    results = {
        pkg: {"available": False, "version": None, "date_published": None,
              "component": None, "matched_series": None}
        for pkg in pkg_list
    }

    url = "https://qa.debian.org/madison.php"
    data = urllib.parse.urlencode({
        "package": " ".join(pkg_list),
        "table": "ubuntu",
        "s": series,
        "text": "on"
    }).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"User-Agent": APP_NAME}
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw_output = resp.read().decode("utf-8")

    for line in raw_output.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 3:
            pkg_name = parts[0]
            version = parts[1]
            location = parts[2]
            comp = location.split("/", 1)[1] if "/" in location else "main"
            if pkg_name in results:
                results[pkg_name] = {
                    "available": True,
                    "version": version,
                    "date_published": None,
                    "component": comp,
                    "matched_series": series,
                }

    return results


def _requery_failed(failed_pkgs, series, lts_series=None):
    """Re-query only the *failed_pkgs* via the fallback checkers (rmadison, web).

    Used for a partial-fallback merge: when the primary Launchpad REST path
    succeeds for most packages but a few individual queries failed, we recover
    availability/version for just those few instead of discarding the whole
    (date-bearing) primary result. Returns a possibly-empty dict.

    If *lts_series* is given, packages still unresolved against *series* are
    re-queried once more against *lts_series* before being given up on.
    """
    if not failed_pkgs:
        return {}
    merged = {}
    try:
        merged = _check_ubuntu_via_rmadison_cli(failed_pkgs, series)
    except Exception:  # pylint: disable=broad-exception-caught
        try:
            merged = _check_ubuntu_via_web_madison(failed_pkgs, series)
        except Exception:  # pylint: disable=broad-exception-caught
            merged = {}

    if lts_series and lts_series != series:
        still_missing = [p for p in failed_pkgs if not merged.get(p, {}).get("available")]
        if still_missing:
            lts_merged = {}
            try:
                lts_merged = _check_ubuntu_via_rmadison_cli(still_missing, lts_series)
            except Exception:  # pylint: disable=broad-exception-caught
                try:
                    lts_merged = _check_ubuntu_via_web_madison(still_missing, lts_series)
                except Exception:  # pylint: disable=broad-exception-caught
                    lts_merged = {}
            for pkg, info in lts_merged.items():
                if info.get("available"):
                    merged[pkg] = info

    return merged


def _lts_top_up(res, still_checker, lts_series):
    """Re-check packages not available in *res* against *lts_series*, merging in any hits."""
    still_missing = [p for p, info in res.items() if not info.get("available")]
    if not still_missing:
        return
    try:
        lts_res = still_checker(still_missing, lts_series)
    except Exception:  # pylint: disable=broad-exception-caught
        return
    for pkg, info in lts_res.items():
        if info.get("available"):
            res[pkg] = info


def _summarize_failures(results, failed):
    """Return e.g. 'TimeoutError: timed out x6, HTTPError: HTTP Error 503 x2' for failed packages."""
    counts = {}
    for pkg in failed:
        reason = (results.get(pkg) or {}).get("error") or "unknown error"
        counts[reason] = counts.get(reason, 0) + 1
    return ", ".join(f"{reason} x{n}" for reason, n in sorted(counts.items(), key=lambda kv: -kv[1]))


def check_ubuntu_availability(packages, series="stonking", lts_series=None, lp=None, meta=None):
    """Check availability of package names in the specified Ubuntu archive series.

    Preference order:
      1. Launchpad REST API (primary; returns publication dates)
      2. rmadison CLI tool (fallback 1; no dates)
      3. web madison API (fallback 2; no dates)

    If *lts_series* is given, a package not found in *series* is also checked
    against it (see get_latest_lts_series()) before being reported as
    unavailable; the per-package "matched_series" key in the result records
    which one actually matched.

    If the primary path succeeds for most packages but a few individual queries
    fail, only those are re-queried via the fallbacks and merged in (so the
    valuable publication dates for the rest are preserved).

    Returns a dict mapping package_name -> dict:
      {"available": bool, "version": str|None, "date_published": str|None,
       "component": str|None, "matched_series": str|None}

    If *meta* is a dict, it is populated with:
      - "ubuntu_source": one of launchpad-api, launchpad-api+partial-fallback,
        rmadison, web-madison, none
      - "archive_map": {package -> {series -> {"version", "date"}}} for every
        Ubuntu series seen (only from the primary REST path; empty otherwise)

    # TODO: point-in-time archive versions (Superseded publication history) would
    # give the exact version present in a series on a past date (Option 3).
    """
    def _set_source(src):
        if meta is not None:
            meta["ubuntu_source"] = src

    def _set_archive(amap):
        if meta is not None:
            meta["archive_map"] = amap

    if not packages:
        _set_source("none")
        _set_archive({})
        return {}

    # 1. Prefer the Launchpad REST API.
    try:
        results, failed, archive_map = _check_ubuntu_via_launchpadlib(
            packages, series, lts_series=lts_series, lp=lp)
        source = "launchpad-api"
        if failed:
            reasons = _summarize_failures(results, failed)
            merged = _requery_failed(failed, series, lts_series=lts_series)
            if merged:
                sys.stderr.write(
                    f"NOTE: {len(failed)} package(s) failed the Launchpad REST API "
                    f"({reasons}); recovered via fallback (no dates for those).\n"
                )
                for pkg, info in merged.items():
                    results[pkg] = info
                source = "launchpad-api+partial-fallback"
            else:
                sys.stderr.write(
                    f"WARNING: {len(failed)} package(s) failed the Launchpad REST API "
                    f"({reasons}) and could not be recovered via fallback; they are "
                    "reported as NOT available in the Ubuntu archive.\n"
                )
        _set_source(source)
        _set_archive(archive_map)
        return results
    except Exception as exc:  # pylint: disable=broad-exception-caught
        sys.stderr.write(f"WARNING: launchpadlib API check failed ({exc}); falling back to rmadison CLI tool...\n")

    _set_archive({})

    # 2. Fall back to the rmadison CLI tool.
    try:
        res = _check_ubuntu_via_rmadison_cli(packages, series)
        if lts_series and lts_series != series:
            _lts_top_up(res, _check_ubuntu_via_rmadison_cli, lts_series)
        _set_source("rmadison")
        return res
    except Exception as exc:  # pylint: disable=broad-exception-caught
        sys.stderr.write(f"WARNING: rmadison CLI tool failed ({exc}); falling back to web madison API...\n")

    # 3. Fall back to the web madison API.
    try:
        res = _check_ubuntu_via_web_madison(packages, series)
        if lts_series and lts_series != series:
            _lts_top_up(res, _check_ubuntu_via_web_madison, lts_series)
        _set_source("web-madison")
        return res
    except Exception as exc:  # pylint: disable=broad-exception-caught
        sys.stderr.write(f"WARNING: web madison API check failed ({exc}).\n")
        _set_source("none")
        return {
            pkg: {"available": False, "version": None, "date_published": None,
                  "component": None, "matched_series": None}
            for pkg in sorted(set(packages))
        }


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
def build_table(results):
    """Render *results* as an ASCII summary table (PPA, Non-kernel, Kernel).

    Returns (table_str, total_non_kernel, total_kernel).
    """
    rows = [(r["label"], len(r["nonkernel"]), len(r["kernel"])) for r in results]
    tot_nk = sum(r[1] for r in rows)
    tot_k = sum(r[2] for r in rows)
    w = max([len(r[0]) for r in rows] + [len("PPA"), len("TOTAL")])
    c_nk = max([len(str(r[1])) for r in rows] + [len(str(tot_nk)), len("Non-kernel")]) + 2
    c_k = max([len(str(r[2])) for r in rows] + [len(str(tot_k)), len("Kernel")]) + 2
    sep = ("+" + "-" * (w + 2) + "+" + "-" * (c_nk + 2) + "+"
           + "-" * (c_k + 2) + "+")

    def row(a, b, c):
        return (f"| {str(a).ljust(w)} | {str(b).center(c_nk)} "
                f"| {str(c).center(c_k)} |")

    lines = [sep, row("PPA", "Non-kernel", "Kernel"), sep]
    lines += [row(*r) for r in rows]
    lines.append(sep)
    lines.append(row("TOTAL", tot_nk, tot_k))
    lines.append(sep)
    return "\n".join(lines), tot_nk, tot_k


def write_details_csv(path, results, ubuntu_info=None, series="stonking", markers=()):
    """Write row-per-package detailed CSV with package names, types, PPA versions, arrival dates, and Ubuntu archive versions."""
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        if ubuntu_info:
            w.writerow([
                "PPA",
                "Package",
                "Type",
                "Version in PPA",
                "Date/Time arrived in PPA",
                f"Version in Ubuntu {series}",
                f"Date/Time arrived in Ubuntu {series}",
                "Comparison (PPA vs Archive)",
                "Matched Ubuntu Series",
            ])
            for r in results:
                versions = r.get("versions", {})
                dates = r.get("dates", {})
                for p in r["nonkernel"]:
                    p_ver = versions.get(p, "unknown")
                    p_date = dates.get(p, "none")
                    info = ubuntu_info.get(p, {})
                    u_ver = info.get("version") if info.get("available") else None
                    u_date = info.get("date_published") if info.get("available") else None
                    u_ver_str = u_ver or "none"
                    u_date_str = u_date or "none"
                    matched = info.get("matched_series") if info.get("available") else None
                    rel = version_rel_str(p_ver, u_ver, markers)
                    w.writerow([r["label"], p, "non-kernel", p_ver, p_date, u_ver_str, u_date_str,
                               rel, matched or "none"])
                for p in r["kernel"]:
                    p_ver = versions.get(p, "unknown")
                    p_date = dates.get(p, "none")
                    w.writerow([r["label"], p, "kernel", p_ver, p_date, "N/A", "N/A", "N/A", "N/A"])
        else:
            w.writerow(["PPA", "Package", "Type", "Version in PPA", "Date/Time arrived in PPA"])
            for r in results:
                versions = r.get("versions", {})
                dates = r.get("dates", {})
                for p in r["nonkernel"]:
                    p_ver = versions.get(p, "unknown")
                    p_date = dates.get(p, "none")
                    w.writerow([r["label"], p, "non-kernel", p_ver, p_date])
                for p in r["kernel"]:
                    p_ver = versions.get(p, "unknown")
                    p_date = dates.get(p, "none")
                    w.writerow([r["label"], p, "kernel", p_ver, p_date])


def _txt_notes(results, skipped):
    """Build the NOTES section lines of the text report."""
    out = ["NOTES", "=" * 5]
    a = out.append
    g_nk, g_k = global_unique_counts(results)
    a("  The TOTAL row is additive: a package published in two PPAs is counted in each, so TOTAL can exceed the number of distinct packages.")
    a(f"  Distinct across ALL PPAs (each name counted once): {g_nk} non-kernel, {g_k} kernel-related.")
    any_border = False
    for r in results:
        if r["borderline"]:
            any_border = True
            a(f"  Borderline (builds kernel modules, kept as non-kernel) in {r['label']}: {', '.join(r['borderline'])}")
    if not any_border:
        a("  No borderline kernel-module packages detected.")
    seen = {}
    for r in results:
        seen.setdefault(tuple(r["nonkernel"]), []).append(r["label"])
    for key, labels in seen.items():
        if len(labels) > 1 and key:
            a(f"  Identical non-kernel package set ({len(key)} pkgs): {', '.join(labels)}")
    for spec, reason in skipped:
        a(f"  Skipped {spec}: {reason}")
    return out


def _package_ppa_line(n, p_ver, ubuntu_info, series, markers=()):
    """Format one non-kernel package's line for the FULL PACKAGE LISTS section."""
    if not ubuntu_info:
        return f"    {n}  (PPA: {p_ver})"
    info = ubuntu_info.get(n, {})
    u_ver = info.get("version") if info.get("available") else None
    matched = info.get("matched_series") if info.get("available") else None
    rel = version_rel_str(p_ver, u_ver, markers)
    u_ver_str = u_ver or "none"
    label = f"{matched} [LTS fallback]" if matched and matched != series else series
    return f"    {n}  (PPA: {p_ver} | {label}: {u_ver_str} [{rel}])"


def _txt_ubuntu_availability_section(results, ubuntu_info, series, lts_series):
    """Build the 'UBUNTU ARCHIVE AVAILABILITY' section lines of the text report."""
    out = ["", "", f"UBUNTU ARCHIVE AVAILABILITY (series: {series})",
           "=" * (32 + len(series)),
           "Note: Base is always PPA package vs Ubuntu archive (PPA older / same / newer than archive)."]
    markers = series_versions(series, lts_series)
    all_nk = sorted({pkg for r in results for pkg in r["nonkernel"]})
    c_older = c_same = c_newer = c_only = lts_matched = 0
    for p in all_nk:
        info = ubuntu_info.get(p, {})
        u_ver = info.get("version") if info.get("available") else None
        matched = info.get("matched_series") if info.get("available") else None
        if matched and matched != series:
            lts_matched += 1
        p_ver = "unknown"
        for r in results:
            if p in r.get("versions", {}):
                p_ver = r["versions"][p]
                break
        rel = version_rel_str(p_ver, u_ver, markers)
        if rel == "PPA older":
            c_older += 1
        elif rel == "PPA same":
            c_same += 1
        elif rel == "PPA newer":
            c_newer += 1
        else:
            c_only += 1

    tot_distinct = len(all_nk)
    out.append(f"Total distinct non-kernel packages checked: {tot_distinct}")
    out.append(f"  - PPA older than Ubuntu {series}: {c_older} ({(c_older/tot_distinct*100):.1f}%)" if tot_distinct else f"  - PPA older: {c_older}")
    out.append(f"  - PPA same as Ubuntu {series}:   {c_same} ({(c_same/tot_distinct*100):.1f}%)" if tot_distinct else f"  - PPA same: {c_same}")
    out.append(f"  - PPA newer than Ubuntu {series}:  {c_newer} ({(c_newer/tot_distinct*100):.1f}%)" if tot_distinct else f"  - PPA newer: {c_newer}")
    out.append(f"  - PPA only (NOT in Ubuntu {series}): {c_only} ({(c_only/tot_distinct*100):.1f}%)" if tot_distinct else f"  - PPA only: {c_only}")
    if lts_series:
        out.append(
            f"  - of which matched only via the {lts_series} LTS fallback (not in {series}): "
            f"{lts_matched} ({(lts_matched/tot_distinct*100):.1f}%)" if tot_distinct
            else f"  - of which matched only via the {lts_series} LTS fallback: {lts_matched}")
    return out


def build_txt(results, skipped, table_str, args, ubuntu_info=None):
    """Build the full text report (table, package lists separated by non-kernel/kernel, notes)."""
    tot_nk = sum(len(r["nonkernel"]) for r in results)
    tot_k = sum(len(r["kernel"]) for r in results)
    out = []
    a = out.append
    a("PPA package count analysis")
    a("=" * 27)
    a("")
    a("Method: Launchpad getPublishedSources (status=Published) via launchpadlib.")
    a("Names deduplicated (same name, different versions/series counted once).")
    a('Kernel filter excludes source names matching "linux*" or "flash-kernel*".')
    mode = "anonymous" if args.anonymous else f"authenticated as {args.lp_user}"
    a(f"Auth mode: {mode}.")
    a(f"Archived PPAs are {'included' if args.include_archived else 'skipped'}.")
    series = str(getattr(args, "ubuntu_series", None) or get_devel_series_for_date(datetime.now()) or _static_devel_series())
    lts_series = _resolved_lts_series(args)
    markers = series_versions(series, lts_series)
    if ubuntu_info:
        if lts_series and lts_series != series:
            a(f"Ubuntu archive availability check: enabled (release series: {series}, "
              f"LTS fallback: {lts_series}).")
        else:
            a(f"Ubuntu archive availability check: enabled (release series: {series}).")
        shown = ", ".join(f"~{m}[.N]" for m in markers) or "none"
        a("Version comparison ignores PPA rebuild suffixes (~ppaN, ~<name>N, -ppaN) and "
          f"backport markers of the compared series: {shown}.")
    a("")
    a("")
    a("SUMMARY TABLE")
    a("=" * 13)
    a("")
    a(table_str)
    a("")
    a("")
    a("FULL PACKAGE LISTS")
    a("=" * 18)
    for r in results:
        a("")
        title = f"{r['label']} ({len(r['nonkernel'])} non-kernel, {len(r['kernel'])} kernel-related)"
        a(title)
        a("-" * len(title))
        a("  Non-kernel packages:")
        if r["nonkernel"]:
            for n in r["nonkernel"]:
                p_ver = r.get("versions", {}).get(n, "unknown")
                a(_package_ppa_line(n, p_ver, ubuntu_info, series, markers))
        else:
            a("    none")
        a("  Kernel-related packages:")
        if r["kernel"]:
            for n in r["kernel"]:
                p_ver = r.get("versions", {}).get(n, "unknown")
                a(f"    {n}  (PPA: {p_ver})")
        else:
            a("    none")

    if ubuntu_info:
        out.extend(_txt_ubuntu_availability_section(results, ubuntu_info, series, lts_series))

    a("")
    a("")
    out.extend(_txt_notes(results, skipped))
    a("")
    a(f"Totals: {tot_nk} unique non-kernel packages, {tot_k} kernel-related packages.")
    return "\n".join(out) + "\n"


def build_json(results, skipped, args, ubuntu_info=None):
    """Build a JSON-serializable dict describing the full analysis."""
    tot_nk = sum(len(r["nonkernel"]) for r in results)
    tot_k = sum(len(r["kernel"]) for r in results)
    g_nk, g_k = global_unique_counts(results)
    series = getattr(args, "ubuntu_series", "stonking")
    no_ubuntu_check = getattr(args, "no_ubuntu_check", False)
    doc = {
        "auth_mode": "anonymous" if args.anonymous else "authenticated",
        "lp_user": None if args.anonymous else args.lp_user,
        "include_archived": bool(args.include_archived),
        "ubuntu_series": series if not no_ubuntu_check else None,
        "lts_series": _resolved_lts_series(args) if not no_ubuntu_check else None,
        "ppas": [
            {
                "spec": r["spec"],
                "label": r["label"],
                "private": r["private"],
                "archived": r["archived"],
                "non_kernel_count": len(r["nonkernel"]),
                "kernel_count": len(r["kernel"]),
                "non_kernel": r["nonkernel"],
                "kernel": r["kernel"],
                "borderline": r["borderline"],
            }
            for r in results
        ],
        "skipped": [{"spec": spec, "reason": reason} for spec, reason in skipped],
        "totals": {
            "non_kernel_additive": tot_nk,
            "kernel_additive": tot_k,
            "non_kernel_distinct_across_ppas": g_nk,
            "kernel_distinct_across_ppas": g_k,
        },
    }
    if ubuntu_info:
        for ppa_entry in doc["ppas"]:
            nk_list = ppa_entry["non_kernel"]
            ppa_entry["ubuntu_availability"] = {
                pkg: ubuntu_info.get(pkg, {"available": False})
                for pkg in nk_list
            }
    return doc


def ubuntu_date_coverage(all_nk, ubuntu_info):
    """Return a coverage dict describing how many packages carry archive dates.

    Only packages that are available in the archive can have an arrival date, so
    the headline percentage is expressed relative to the available count.
    """
    ubuntu_info = ubuntu_info or {}
    total = len(all_nk)
    available = sum(1 for p in all_nk if ubuntu_info.get(p, {}).get("available"))
    dated = sum(1 for p in all_nk
                if parse_csv_date(ubuntu_info.get(p, {}).get("date_published")) is not None)
    pct = (dated / available * 100) if available else 0.0
    return {
        "distinct_non_kernel": total,
        "available_in_ubuntu": available,
        "with_arrival_date": dated,
        "date_coverage_pct_of_available": round(pct, 1),
    }


def archive_date_coverage(all_nk, archive, series):
    """Coverage of arrival dates for *series* using the multi-series archive map."""
    total = len(all_nk)
    available = dated = 0
    for p in all_nk:
        ver, date = archive_ver_date(archive, p, series)
        if ver is not None:
            available += 1
            if parse_csv_date(date) is not None:
                dated += 1
    pct = (dated / available * 100) if available else 0.0
    return {
        "distinct_non_kernel": total,
        "available_in_ubuntu": available,
        "with_arrival_date": dated,
        "date_coverage_pct_of_available": round(pct, 1),
    }


def _archive_series_seen(archive_map):
    """Return the sorted set of Ubuntu series present in an archive map."""
    seen = set()
    for series_map in (archive_map or {}).values():
        seen.update(series_map.keys())
    return sorted(seen)


def build_scan_meta(results, skipped, ubuntu_info, series, ubuntu_source, args, archive_map=None):
    """Build the scan-metadata (side-car) dict recording data provenance."""
    g_nk, g_k = global_unique_counts(results)
    all_nk = sorted({pkg for r in results for pkg in r["nonkernel"]})
    if getattr(args, "test", False):
        auth_mode = "test-mode"
    elif args.anonymous:
        auth_mode = "anonymous"
    else:
        auth_mode = "authenticated"
    return {
        "tool": APP_NAME,
        "tool_version": TOOL_VERSION,
        "execution_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "auth_mode": auth_mode,
        "lp_user": None if args.anonymous else getattr(args, "lp_user", None),
        "ubuntu_series": series,
        "lts_series": _resolved_lts_series(args),
        "ubuntu_source": ubuntu_source,
        "archive_series_seen": _archive_series_seen(archive_map),
        "analyzed_ppas": len(results),
        "skipped_ppas": [{"spec": spec, "reason": reason} for spec, reason in skipped],
        "totals": {
            "non_kernel_additive": sum(len(r["nonkernel"]) for r in results),
            "kernel_additive": sum(len(r["kernel"]) for r in results),
            "non_kernel_distinct": g_nk,
            "kernel_distinct": g_k,
        },
        "ubuntu_coverage": ubuntu_date_coverage(all_nk, ubuntu_info),
    }


def write_scan_meta(path, meta):
    """Write the scan-metadata dict to *path* as pretty JSON."""
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2)
        fh.write("\n")


def write_archive_map(path, archive_map, scan_series):
    """Write the multi-series Ubuntu archive map to *path* as pretty JSON."""
    doc = {
        "tool": APP_NAME,
        "tool_version": TOOL_VERSION,
        "scan_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "scan_series": scan_series,
        "series_seen": _archive_series_seen(archive_map),
        "packages": archive_map,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")


def load_latest_archive_map(outdir="."):
    """Load the latest pe-ppa-package-archive_*.json side-car.

    Returns (packages_map, series_seen). Both are empty if none is found.
    """
    files = sorted(glob.glob(os.path.join(outdir, "pe-ppa-package-archive_*.json")))
    if not files:
        return {}, []
    try:
        with open(files[-1], "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        packages = doc.get("packages", {}) or {}
        series_seen = doc.get("series_seen") or _archive_series_seen(packages)
        return packages, series_seen
    except (OSError, ValueError):
        return {}, []


def archive_ver_date(archive_map, pkg, series):
    """Return (version, date) for *pkg* in *series* from the archive map, else (None, None)."""
    entry = (archive_map or {}).get(pkg, {}).get(series)
    if entry:
        return entry.get("version"), entry.get("date")
    return None, None


def archive_ver_date_with_fallback(archive_map, pkg, series, lts_series=None):
    """Like archive_ver_date(), but also tries *lts_series* if *pkg* isn't in *series*.

    Returns (version, date, matched_series); matched_series is None if *pkg* is
    in neither series.
    """
    ver, date = archive_ver_date(archive_map, pkg, series)
    if ver is not None:
        return ver, date, series
    if lts_series and lts_series != series:
        ver, date = archive_ver_date(archive_map, pkg, lts_series)
        if ver is not None:
            return ver, date, lts_series
    return None, None, None


# Offline last resort ONLY. The series list is always looked up live from
# Launchpad; this table is used (together with a visible warning) just when
# Launchpad cannot be reached. Past entries never change; when a new series is
# opened/released, close the previous open-ended entry ("9999-12-31") and append
# the new one so the offline assumptions stay close to reality.
UBUNTU_SERIES_TIMELINE = [
    ("jammy", "22.04", "2021-10-15", "2022-04-21"),
    ("kinetic", "22.10", "2022-04-26", "2022-10-20"),
    ("lunar", "23.04", "2022-10-27", "2023-04-20"),
    ("mantic", "23.10", "2023-04-25", "2023-10-16"),
    ("noble", "24.04", "2023-10-23", "2024-04-25"),
    ("oracular", "24.10", "2024-04-29", "2024-10-11"),
    ("plucky", "25.04", "2024-10-17", "2025-04-17"),
    ("questing", "25.10", "2025-04-22", "2025-10-09"),
    ("resolute", "26.04", "2025-10-09", "2026-04-23"),
    ("stonking", "26.10", "2026-04-24", "2026-10-15"),
    ("tenacious", "27.04", "2026-10-15", "9999-12-31"),
]

# Per-process memo of the Launchpad lookups (one network round-trip per run, not
# one per quarter/report) and of which warnings were already shown.
_SERIES_CACHE = {}
_WARNED = set()


def _reset_series_caches():
    """Forget memoized Launchpad series lookups and shown warnings (used by tests)."""
    _SERIES_CACHE.clear()
    _WARNED.clear()


def _warn_once(key, message):
    """Log *message* as a warning the first time *key* is seen in this process."""
    if key not in _WARNED:
        _WARNED.add(key)
        LOG.warning(message)


def _static_devel_series():
    """Return the open-ended (current development) series of the offline table."""
    return max(UBUNTU_SERIES_TIMELINE, key=lambda s: (s[3], s[2]))[0]


# Launchpad's API is sometimes slow (a single request can take several seconds,
# and the series list is ~230 KB), so a lookup is retried with a generous timeout
# before Launchpad is considered unreachable.
SERIES_LOOKUP_TIMEOUT = 15
SERIES_LOOKUP_ATTEMPTS = 3


def _describe_error(exc):
    """Return a short 'ExceptionType: message' description of *exc* for log messages."""
    return f"{type(exc).__name__}: {exc}"


def _http_get_text(url, timeout=SERIES_LOOKUP_TIMEOUT, attempts=SERIES_LOOKUP_ATTEMPTS):
    """GET *url* and return the body text, retrying (1s, 2s, ... backoff) on any error.

    Raises the last exception if every attempt fails.
    """
    for attempt in range(1, attempts + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": APP_NAME})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8")
        except Exception as exc:  # pylint: disable=broad-exception-caught
            if attempt == attempts:
                raise
            LOG.debug("%s: attempt %d/%d failed (%s); retrying", url, attempt, attempts,
                      _describe_error(exc))
            time.sleep(attempt)
    raise AssertionError("unreachable")  # pragma: no cover


def _lookup_live_devel_series():
    """Return (series, error): the current development series from Launchpad, else (None, reason)."""
    errors = []
    # 1. Try Launchpad REST API
    try:
        data = json.loads(_http_get_text("https://api.launchpad.net/1.0/ubuntu"))
        codename = data.get("current_series_link", "").rstrip("/").split("/")[-1]
        if codename:
            return str(codename), None
        errors.append("no current_series_link in the API response")
    except Exception as exc:  # pylint: disable=broad-exception-caught
        errors.append(_describe_error(exc))

    # 2. Fallback to launchpad.net/ubuntu web page
    try:
        html = _http_get_text("https://launchpad.net/ubuntu", attempts=1)
        m = (re.search(r"\"current_series_link\":\s*\"[^\"]*/ubuntu/([a-z]+)\"", html)
             or re.search(r"href=\"/ubuntu/([a-z]+)\"[^>]*class=\"sprite distribution\"", html))
        if m:
            return m.group(1), None
        errors.append("current series not found on launchpad.net/ubuntu")
    except Exception as exc:  # pylint: disable=broad-exception-caught
        errors.append(_describe_error(exc))
    return None, "; ".join(errors)


def get_current_devel_series():
    """Return the current active Ubuntu development release codename.

    Always looked up from Launchpad (once per run, with retries). If that still
    fails, the offline table's open-ended series is assumed instead and a
    warning says so (including why the lookup failed), rather than silently
    using a possibly outdated name.
    """
    if "devel" not in _SERIES_CACHE:
        name, error = _lookup_live_devel_series()
        if name is None:
            name = _static_devel_series()
            _warn_once("devel", (
                f"Launchpad not reachable ({error}); assuming the current Ubuntu "
                f"development series is '{name}' (from the built-in series list, "
                "which may be outdated; use --ubuntu-series to override)."))
        _SERIES_CACHE["devel"] = name
    return _SERIES_CACHE["devel"]


def is_lts(series_version):
    """Return True if *series_version* (e.g. "24.04") is an Ubuntu LTS release.

    LTS releases are the even-year ".04" releases (22.04, 24.04, 26.04, ...).
    """
    m = re.match(r'^(\d+)\.04$', str(series_version or "").strip())
    return bool(m) and int(m.group(1)) % 2 == 0


def _lookup_live_series_timeline():
    """Return (series_list, error): [(name, version, created, released)] from Launchpad, else (None, reason)."""
    try:
        data = json.loads(_http_get_text("https://api.launchpad.net/1.0/ubuntu/series"))
        fetched = []
        for entry in data.get("entries", []):
            name = entry.get("name")
            ver = entry.get("version") or ""
            created = (entry.get("date_created") or "1970-01-01")[:10]
            released = (entry.get("datereleased") or "9999-12-31")[:10]
            if name:
                fetched.append((name, ver, created, released))
        if fetched:
            return fetched, None
        return None, "the series list in the API response was empty"
    except Exception as exc:  # pylint: disable=broad-exception-caught
        return None, _describe_error(exc)


def _fetch_series_timeline():
    """Return [(name, version, date_created, date_released), ...] for every
    known Ubuntu series: the live Launchpad series list (looked up once per
    run, with retries), or the offline UBUNTU_SERIES_TIMELINE if that fails.
    """
    if "timeline" not in _SERIES_CACHE:
        fetched, error = _lookup_live_series_timeline()
        _SERIES_CACHE["timeline_live"] = fetched is not None
        _SERIES_CACHE["timeline_error"] = error
        _SERIES_CACHE["timeline"] = fetched if fetched is not None else UBUNTU_SERIES_TIMELINE
    return _SERIES_CACHE["timeline"]


def series_versions(*series_names):
    """Return the sorted release versions ("26.04", ...) of the named Ubuntu series.

    Resolved dynamically from the series list (live from Launchpad, with the
    offline table as last resort), so it follows whatever series are being
    compared against - e.g. resolute -> "26.04", noble -> "24.04", or a future
    LTS such as "28.04" once it exists. Unknown/empty names are skipped.
    """
    by_name = {name: ver for name, ver, _created, _released in _fetch_series_timeline() if ver}
    return tuple(sorted({by_name[n] for n in series_names if n and n in by_name}))


def get_devel_series_for_date(target_dt=None):
    """Determine which Ubuntu release series was in active development on target_dt."""
    if not target_dt or target_dt.date() >= datetime.now().date():
        return get_current_devel_series()

    dt_str = target_dt.strftime("%Y-%m-%d")
    for name, _ver, created, released in _fetch_series_timeline():
        if created <= dt_str <= released and name:
            return str(name)

    return get_current_devel_series()


def get_latest_lts_series(target_dt=None):
    """Return the codename of the latest Ubuntu LTS release available as of
    *target_dt* (defaults to now), or None if no LTS release is known to have
    been released by that date.

    Used as a fallback archive series: when a package isn't published in the
    development/target series, it's also checked against this one before being
    reported as "PPA only".
    """
    when = target_dt or datetime.now()
    dt_str = when.strftime("%Y-%m-%d")
    candidates = [
        (name, released) for name, ver, _created, released in _fetch_series_timeline()
        if is_lts(ver) and released <= dt_str
    ]
    if not candidates:
        return None
    latest = max(candidates, key=lambda c: c[1])[0]
    # Past releases never change, so the offline table is reliable for historical
    # dates; only "latest as of now" can be outdated when Launchpad is unreachable.
    if (not _SERIES_CACHE.get("timeline_live", True)
            and when.date() >= datetime.now().date()):
        _warn_once("lts", (
            f"Launchpad not reachable ({_SERIES_CACHE.get('timeline_error')}); assuming "
            f"the latest LTS is '{latest}' (from the built-in series list, which may "
            "be outdated; use --lts-series to override)."))
    return latest


def _resolved_lts_series(args, target_dt=None):
    """Return the configured LTS fallback series for *args*, or None if disabled.

    Honors --lts-series (explicit override) and --no-lts-fallback; otherwise
    auto-detects the latest LTS release as of *target_dt* (default: now).
    """
    if getattr(args, "no_lts_fallback", False):
        return None
    override = getattr(args, "lts_series", None)
    if override:
        return override
    return get_latest_lts_series(target_dt)


def parse_target_date(val):
    """Parse a date string like '20260101' or '2026-01-01' into a datetime object (end of day 23:59:59)."""
    if not val or str(val).lower() in ("latest", "today", "true", "none"):
        return datetime.now()
    s = str(val).strip().replace("-", "").replace("/", "")
    if len(s) == 8 and s.isdigit():
        return datetime(int(s[:4]), int(s[4:6]), int(s[6:8]), 23, 59, 59)
    try:
        return datetime.fromisoformat(val)
    except ValueError:
        return datetime.now()


def parse_csv_date(dt_str):
    """Parse a date string from CSV into a datetime object."""
    if not dt_str or str(dt_str).lower() in ("none", "n/a", ""):
        return None
    try:
        s = str(dt_str).strip().replace("T", " ")
        if "." in s:
            s = s.split(".", maxsplit=1)[0]
        if "+" in s:
            s = s.split("+", maxsplit=1)[0]
        return datetime.strptime(s.strip(), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        try:
            return datetime.strptime(str(dt_str).strip()[:10], "%Y-%m-%d")
        except ValueError:
            return None


def _arrived_by(date_str, target_dt):
    """True if a PPA arrival date is unknown, or on/before target_dt (historical filter)."""
    dt = parse_csv_date(date_str)
    return dt is None or dt <= target_dt


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
_NO_UBUNTU_DATES_WARNING = (
    "WARNING: no 'arrived in Ubuntu' dates are available in the scan data.\n"
    "         Historical / quarterly PPA-vs-archive comparison is therefore\n"
    "         unreliable: packages present in the archive cannot be confirmed\n"
    "         as-of a past date and all fall into 'PPA only'.\n"
    "         This happens when the scan used the rmadison/web fallback instead\n"
    "         of the Launchpad REST API. Re-run a scan (primary API) to capture\n"
    "         archive publication dates for accurate historical statistics.\n"
)


def _has_ubuntu_dates_in_csv(csv_path):
    """Return True if the detailed CSV has at least one Ubuntu arrival date set."""
    try:
        with open(csv_path, "r", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            date_col = None
            for col in reader.fieldnames or []:
                if "arrived in Ubuntu" in col:
                    date_col = col
            if not date_col:
                return False
            for r in reader:
                if parse_csv_date(r.get(date_col)) is not None:
                    return True
    except OSError:
        return False
    return False


def _has_ubuntu_dates_in_info(ubuntu_info):
    """Return True if any ubuntu_info entry carries a publication date."""
    if not ubuntu_info:
        return False
    return any(parse_csv_date(v.get("date_published")) is not None
               for v in ubuntu_info.values())


def _csv_ubuntu_coverage(csv_path):
    """Coverage of Ubuntu arrival dates among distinct non-kernel packages in a CSV.

    Returns {distinct_non_kernel, available_in_ubuntu, with_arrival_date,
    date_coverage_pct_of_available}. The percentage is relative to the packages
    that are actually present in the archive (only those can carry a date).
    """
    seen = {}
    try:
        with open(csv_path, "r", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            ver_col = None
            date_col = None
            for c in reader.fieldnames or []:
                if c.startswith("Version in Ubuntu"):
                    ver_col = c
                if "arrived in Ubuntu" in c:
                    date_col = c
            for r in reader:
                if r.get("Type") != "non-kernel":
                    continue
                pkg = r.get("Package")
                if pkg in seen:
                    continue
                ver = (r.get(ver_col) if ver_col else None) or r.get("Version in stonking")
                avail = ver not in (None, "none", "N/A", "")
                dated = parse_csv_date(r.get(date_col)) is not None if date_col else False
                seen[pkg] = (avail, dated)
    except OSError:
        pass
    total = len(seen)
    available = sum(1 for a, _d in seen.values() if a)
    dated = sum(1 for _a, d in seen.values() if d)
    pct = (dated / available * 100) if available else 0.0
    return {
        "distinct_non_kernel": total,
        "available_in_ubuntu": available,
        "with_arrival_date": dated,
        "date_coverage_pct_of_available": round(pct, 1),
    }


def _coverage_metric_line(cov):
    """Format the Ubuntu arrival-date coverage as an aligned OVERALL METRICS line."""
    label = "Ubuntu arrival-date coverage:"
    return (f"  {label:<36} {cov['with_arrival_date']:>5} / {cov['available_in_ubuntu']} "
            f"available ({cov['date_coverage_pct_of_available']:.1f}%)")


def _csv_scanned_series(fieldnames):
    """Extract the Ubuntu series the CSV was scanned against, from its headers."""
    for col in fieldnames or []:
        if col.startswith("Version in Ubuntu "):
            return col[len("Version in Ubuntu "):].strip()
        if col.startswith("Date/Time arrived in Ubuntu "):
            return col[len("Date/Time arrived in Ubuntu "):].strip()
    return None


def _csv_scanned_ubuntu_version(row):
    """Return the (scanned-series) Ubuntu version recorded on a detailed-CSV row."""
    for key, val in row.items():
        if key and key.startswith("Version in Ubuntu"):
            return val
    return row.get("Version in stonking")


def _series_mismatch_note(target_series, scanned_series):
    """Return a note string when reporting a series not covered by the scan snapshot."""
    return (
        f"NOTE: report series '{target_series}' differs from the scanned archive "
        f"snapshot '{scanned_series}', and no multi-series archive data for "
        f"'{target_series}' is available; the comparison uses the '{scanned_series}' "
        "snapshot as an approximation (re-scan to capture multi-series data).\n"
    )


def _rel_counts(rels):
    """Return (older, same, newer, only) counts from an iterable of comparison strings."""
    older = same = newer = only = 0
    for rel in rels:
        older += rel == "PPA older"
        same += rel == "PPA same"
        newer += rel == "PPA newer"
        only += rel == "PPA only"
    return older, same, newer, only


_PCT_COL_WIDTH = 14


def _pct_cell(count, total):
    """Format a 'PER-PPA BREAKDOWN' cell as 'count (pct%)', pct relative to *total*."""
    pct = (count / total * 100) if total else 0.0
    return f"{count} ({pct:.1f}%)"


_PER_PPA_HDR = (f"  {'PPA':<45} | {'Non-Kernel':<10} | {'PPA older':<{_PCT_COL_WIDTH}} | "
                f"{'PPA same':<{_PCT_COL_WIDTH}} | {'PPA newer':<{_PCT_COL_WIDTH}} | "
                f"{'PPA only':<{_PCT_COL_WIDTH}} | {'Kernel':<7}")


def _rep_date_str(is_historical, target_dt):
    """Return the human-readable 'Reporting date' suffix for report headers."""
    if is_historical:
        return target_dt.strftime("%Y-%m-%d") + f" (status as of {target_dt.strftime('%Y-%m-%d')})"
    return datetime.now().strftime("%Y-%m-%d - %H:%M:%S") + " (status as of today)"


def _pct(numerator, denominator):
    """Return the percentage (0..100, one decimal) or 0.0 when the denominator is 0."""
    return round(numerator * 100.0 / denominator, 1) if denominator else 0.0


def _overall_csv_rows(series, stats, with_ubuntu):
    """Return (header, rows) for the OVERALL METRICS part of the report CSV.

    One row per metric. The in-memory and the CSV-sourced report paths keep
    their totals under slightly different keys (tot_nk/g_nk vs
    total_nk/kernel_names), which is normalised here.
    """
    total_nk = stats.get("tot_nk", stats.get("total_nk", 0))
    dist_nk = stats.get("g_nk", stats.get("total_nk", 0))
    total_k = stats.get("tot_k", len(stats.get("kernel_names", ())))
    dist_k = stats.get("g_k", len(stats.get("kernel_names", ())))
    rows = [
        ("Analyzed PPAs", stats.get("analyzed_ppas", 0), ""),
        ("Total Non-Kernel Package Entries (additive)", total_nk, ""),
        ("Total Kernel Package Entries (additive)", total_k, ""),
        ("Distinct Non-Kernel Packages", dist_nk, ""),
        ("Distinct Kernel Packages", dist_k, ""),
    ]
    if with_ubuntu:
        rows += [
            (f"PPA older than archive ({series})", stats.get("older", 0),
             _pct(stats.get("older", 0), dist_nk)),
            (f"PPA same as archive ({series})", stats.get("same", 0),
             _pct(stats.get("same", 0), dist_nk)),
            (f"PPA newer than archive ({series})", stats.get("newer", 0),
             _pct(stats.get("newer", 0), dist_nk)),
            (f"PPA only (NOT in archive {series})", stats.get("only", 0),
             _pct(stats.get("only", 0), dist_nk)),
        ]
        if stats.get("lts_series"):
            rows.append((f"... of which via {stats['lts_series']} LTS fallback",
                         stats.get("lts_matched", 0), _pct(stats.get("lts_matched", 0), dist_nk)))
    return ["Metric", "Count", "Percentage"], rows


def _per_ppa_csv_rows(per_ppa):
    """Return (header, rows) for the PER-PPA BREAKDOWN part of the report CSV.

    One row per PPA with raw counts plus each comparison's share of that PPA's
    own non-kernel packages (the same percentages the text report shows).
    """
    header = ["PPA", "Non-Kernel", "Kernel", "PPA older", "PPA same", "PPA newer", "PPA only",
              "PPA older %", "PPA same %", "PPA newer %", "PPA only %"]
    keys = ("ppa_older", "ppa_same", "ppa_newer", "ppa_only")
    rows = []
    for e in per_ppa:
        nk = e.get("non_kernel", 0)
        has = all(k in e for k in keys)
        vals = [e[k] for k in keys] if has else [""] * 4
        pcts = [_pct(v, nk) for v in vals] if has else [""] * 4
        rows.append([e.get("ppa", ""), nk, e.get("kernel", 0)] + vals + pcts)
    return header, rows


def write_report_csv(path, series, stats, per_ppa, with_ubuntu, mode="today",
                     reporting_date=None, lts_series=None):
    """Write the OVERALL METRICS and PER-PPA BREAKDOWN as a CSV file.

    Layout: a few identification lines, the OVERALL METRICS block
    (Metric,Count,Percentage), a blank line, then the PER-PPA BREAKDOWN table.
    *stats* is the same dict the text report is rendered from, so the numbers
    always match what is printed.
    """
    overall_header, overall_rows = _overall_csv_rows(series, stats, with_ubuntu)
    per_header, per_rows = _per_ppa_csv_rows(per_ppa)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Tool", f"{APP_NAME} {TOOL_VERSION}"])
        w.writerow(["Ubuntu Series", series])
        if with_ubuntu and lts_series:
            w.writerow(["LTS Fallback Series", lts_series])
        w.writerow(["Mode", mode])
        if reporting_date:
            w.writerow(["Reporting Date", str(reporting_date)])
        w.writerow([])
        w.writerow(["OVERALL METRICS", "", ""])
        w.writerow(overall_header)
        w.writerows(overall_rows)
        w.writerow([])
        pad = [""] * (len(per_header) - 1)
        w.writerow(["PER-PPA BREAKDOWN"] + pad)
        w.writerow(per_header)
        w.writerows(per_rows)


def _write_report_header(series_label, rep_date_str):
    """Write the shared REPORTING PHASE header block."""
    exec_date = datetime.now().strftime("%Y-%m-%d - %H:%M:%S")
    sys.stdout.write("\n" + "=" * 95 + "\n")
    sys.stdout.write("REPORTING PHASE\n")
    sys.stdout.write(series_label + "\n")
    sys.stdout.write(f"Execution date: {exec_date}\n")
    sys.stdout.write(f"Reporting date: {rep_date_str}\n")
    sys.stdout.write("Note: Base is always PPA package vs Ubuntu archive "
                     "(PPA older / same / newer than archive)\n")
    sys.stdout.write("=" * 95 + "\n")


def _per_ppa_from_items(nk_items, k_items, rel_fn):
    """Build per-PPA aggregate rows from CSV (row, ubuntu-col) item tuples."""
    per_ppa = []
    for ppa in sorted({it[0]["PPA"] for it in nk_items + k_items}):
        p_nk = [it for it in nk_items if it[0]["PPA"] == ppa]
        p_k = [it for it in k_items if it[0]["PPA"] == ppa]
        older, same, newer, only = _rel_counts(rel_fn(r, u) for r, u in p_nk)
        per_ppa.append({
            "ppa": ppa, "non_kernel": len(p_nk), "kernel": len(p_k),
            "ppa_older": older, "ppa_same": same, "ppa_newer": newer, "ppa_only": only,
        })
    return per_ppa


def _overlap_from_items(nk_items):
    """Return {package: [ppas]} for packages published in more than one PPA."""
    pkg_ppas = {}
    for it in nk_items:
        pkg_ppas.setdefault(it[0]["Package"], set()).add(it[0]["PPA"])
    return {p: sorted(s) for p, s in pkg_ppas.items() if len(s) > 1}


def _aggregate_csv_items(rows, rel_fn):
    """Aggregate CSV report rows into distinct counts, per-PPA rows and overlap."""
    nk_items = [it for it in rows if it[0]["Type"] == "non-kernel"]
    k_items = [it for it in rows if it[0]["Type"] == "kernel"]
    distinct = {}
    for r, u_col in nk_items:
        distinct.setdefault(r["Package"], rel_fn(r, u_col))
    return {
        "analyzed_ppas": len({it[0]["PPA"] for it in rows}),
        "distinct": distinct,
        "kernel_names": {it[0]["Package"] for it in k_items},
        "per_ppa": _per_ppa_from_items(nk_items, k_items, rel_fn),
        "shared": _overlap_from_items(nk_items),
    }


def _write_per_ppa_breakdown(per_ppa, with_ubuntu=True):
    """Write the shared PER-PPA BREAKDOWN table.

    Each older/same/newer/only count is shown with its percentage of that
    PPA's own non-kernel package count (not the cross-PPA total).
    """
    sys.stdout.write("\n=== PER-PPA BREAKDOWN ===\n\n")
    sys.stdout.write(_PER_PPA_HDR + "\n")
    sys.stdout.write("  " + "-" * (len(_PER_PPA_HDR) - 2) + "\n")
    for e in per_ppa:
        nk = e["non_kernel"]
        if with_ubuntu:
            older = _pct_cell(e["ppa_older"], nk)
            same = _pct_cell(e["ppa_same"], nk)
            newer = _pct_cell(e["ppa_newer"], nk)
            only = _pct_cell(e["ppa_only"], nk)
        else:
            older = same = newer = only = "N/A"
        sys.stdout.write(f"  {e['ppa']:<45} | {nk:^10} | {older:^{_PCT_COL_WIDTH}} | "
                         f"{same:^{_PCT_COL_WIDTH}} | {newer:^{_PCT_COL_WIDTH}} | "
                         f"{only:^{_PCT_COL_WIDTH}} | {e['kernel']:^7}\n")


def _write_overlap_section(shared):
    """Write the shared PACKAGE OVERLAP section and trailing rule."""
    sys.stdout.write("\n=== PACKAGE OVERLAP (Published in >1 PPA) ===\n\n")
    sys.stdout.write(f"  Distinct packages published in multiple PPAs: {len(shared)}\n")
    for p, p_list in sorted(shared.items()):
        sys.stdout.write(f"    - {p} ({len(p_list)} PPAs): {', '.join(p_list)}\n")
    sys.stdout.write("=" * 95 + "\n\n")


def _filter_results_by_date(results, is_historical, target_dt):
    """Return scan results with packages filtered to those arrived by target_dt."""
    filtered = []
    for r in results:
        dates = r.get("dates", {})
        nk = [p for p in r["nonkernel"] if not is_historical or _arrived_by(dates.get(p), target_dt)]
        k = [p for p in r["kernel"] if not is_historical or _arrived_by(dates.get(p), target_dt)]
        filtered.append({"spec": r["spec"], "label": r["label"], "nonkernel": nk,
                         "kernel": k, "versions": r.get("versions", {}), "dates": dates})
    return filtered


def _memory_rel_fn(udata, series, target_dt, is_historical, lts_hits=None):
    """Return (rel_fn, has_target_series) computing PPA-vs-archive comparison in memory.

    If *lts_hits* is a list, package names whose comparison matched via the
    LTS fallback series (udata.lts_series) rather than *series* are appended.
    """
    has_series = bool(udata.archive) and series in (udata.series_seen or [])
    lts_series = udata.lts_series
    markers = series_versions(series, lts_series)

    def _record_hit(pkg, matched):
        if lts_hits is not None and matched and matched == lts_series and matched != series:
            lts_hits.append(pkg)

    def _rel(pkg, p_ver):
        if is_historical and has_series:
            u_ver, u_date_s, matched = archive_ver_date_with_fallback(
                udata.archive, pkg, series, lts_series)
            u_dt = parse_csv_date(u_date_s)
            u_avail = u_ver is not None and (u_dt is not None and u_dt <= target_dt)
            if u_avail:
                _record_hit(pkg, matched)
            return version_rel_str(p_ver, u_ver if u_avail else None, markers)
        u_info = udata.info.get(pkg, {}) if udata.info else {}
        u_dt = parse_csv_date(u_info.get("date_published"))
        u_avail = u_info.get("available") and (not is_historical or (u_dt is not None and u_dt <= target_dt))
        if u_avail:
            _record_hit(pkg, u_info.get("matched_series"))
        return version_rel_str(p_ver, u_info.get("version") if u_avail else None, markers)

    return _rel, has_series


def _memory_global_versions(filtered_results):
    """Return a first-seen {package: version} map across all filtered PPA results."""
    gv = {}
    for r in filtered_results:
        for pkg, ver in r.get("versions", {}).items():
            gv.setdefault(pkg, ver)
    return gv


def _memory_per_ppa(filtered_results, with_ubuntu, rel_fn):
    """Build per-PPA aggregate rows for in-memory scan results."""
    per_ppa = []
    for r in filtered_results:
        entry = {"ppa": r["label"], "non_kernel": len(r["nonkernel"]), "kernel": len(r["kernel"])}
        if with_ubuntu:
            versions = r.get("versions", {})
            older, same, newer, only = _rel_counts(
                rel_fn(p, versions.get(p, "unknown")) for p in r["nonkernel"])
            entry.update(ppa_older=older, ppa_same=same, ppa_newer=newer, ppa_only=only)
        per_ppa.append(entry)
    return per_ppa


def _memory_overlap(filtered_results):
    """Return {package: [ppas]} for packages published in more than one PPA."""
    pkg_ppas = {}
    for r in filtered_results:
        for p in r["nonkernel"]:
            pkg_ppas.setdefault(p, []).append(r["label"])
    return {p: sorted(v) for p, v in pkg_ppas.items() if len(v) > 1}


def _memory_metrics(filtered_results, with_ubuntu, rel_fn):
    """Compute distinct counts, comparison totals, per-PPA rows and overlap."""
    all_nk = sorted({pkg for r in filtered_results for pkg in r["nonkernel"]})
    gvers = _memory_global_versions(filtered_results)
    if with_ubuntu:
        older, same, newer, only = _rel_counts(rel_fn(p, gvers.get(p, "unknown")) for p in all_nk)
    else:
        older = same = newer = only = 0
    return {
        "all_nk": all_nk, "older": older, "same": same, "newer": newer, "only": only,
        "per_ppa": _memory_per_ppa(filtered_results, with_ubuntu, rel_fn),
        "shared": _memory_overlap(filtered_results),
    }


def _write_memory_overall(series, stats, with_ubuntu):
    """Write the OVERALL METRICS block for an in-memory report."""
    dist = len(stats["all_nk"])
    sys.stdout.write("\n=== OVERALL METRICS ===\n\n")
    sys.stdout.write(f"  {'Analyzed PPAs:':<36} {stats['analyzed_ppas']:>5}\n")
    sys.stdout.write(f"  {'Total Non-Kernel Package Entries:':<36} {stats['tot_nk']:>5} (additive)\n")
    sys.stdout.write(f"  {'Total Kernel Package Entries:':<36} {stats['tot_k']:>5} (additive)\n")
    sys.stdout.write(f"  {'Distinct Non-Kernel Packages:':<36} {stats['g_nk']:>5}\n")
    sys.stdout.write(f"  {'Distinct Kernel Packages:':<36} {stats['g_k']:>5}\n")
    if with_ubuntu:
        for label, key in ((f"PPA older than archive ({series}):", "older"),
                           (f"PPA same as archive ({series}):", "same"),
                           (f"PPA newer than archive ({series}):", "newer"),
                           (f"PPA only (NOT in archive {series}):", "only")):
            val = stats[key]
            pct = (val / dist * 100) if dist else 0
            sys.stdout.write(f"  {label:<36} {val:>5} ({pct:>5.1f}%)\n")
        if stats.get("lts_series"):
            lts_val = stats.get("lts_matched", 0)
            pct = (lts_val / dist * 100) if dist else 0
            label = f"... of which via {stats['lts_series']} LTS fallback:"
            sys.stdout.write(f"  {label:<36} {lts_val:>5} ({pct:>5.1f}%)\n")
        if stats["is_historical"] and stats["coverage"]:
            sys.stdout.write(_coverage_metric_line(stats["coverage"]) + "\n")


def _memory_report_doc(series, stats):
    """Build the JSON document for an in-memory report."""
    return {
        "tool": APP_NAME,
        "tool_version": TOOL_VERSION,
        "execution_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "mode": stats["mode"],
        "reporting_date": stats["reporting_date"],
        "ubuntu_series": series,
        "lts_series": stats.get("lts_series"),
        "lts_matched": stats.get("lts_matched", 0),
        "analyzed_ppas": stats["analyzed_ppas"],
        "totals": {
            "non_kernel_additive": stats["tot_nk"], "kernel_additive": stats["tot_k"],
            "non_kernel_distinct": stats["g_nk"], "kernel_distinct": stats["g_k"],
            "ppa_older": stats["older"], "ppa_same": stats["same"],
            "ppa_newer": stats["newer"], "ppa_only": stats["only"],
        },
        "ubuntu_coverage": stats["coverage"],
        "per_ppa": stats["per_ppa"],
        "package_overlap": stats["shared"],
    }


def _report_from_in_memory(results, series="stonking", target_date_str="today",
                           as_json=False, udata=None):
    """Format and print statistics from in-memory scan results as of target_date_str."""
    udata = udata or UbuntuData()
    ubuntu_info = udata.info
    with_ubuntu = bool(ubuntu_info)
    target_dt = parse_target_date(target_date_str)
    is_historical = target_date_str not in ("today", "latest", None)
    if is_historical and ubuntu_info and not _has_ubuntu_dates_in_info(ubuntu_info):
        sys.stderr.write(_NO_UBUNTU_DATES_WARNING)

    lts_hits = []
    rel_fn, has_series = _memory_rel_fn(udata, series, target_dt, is_historical, lts_hits=lts_hits)
    if is_historical and not has_series and udata.scan_series and series != udata.scan_series:
        sys.stderr.write(_series_mismatch_note(series, udata.scan_series))

    filtered = _filter_results_by_date(results, is_historical, target_dt)
    stats = _memory_metrics(filtered, with_ubuntu, rel_fn)
    stats["analyzed_ppas"] = len(filtered)
    stats["tot_nk"] = sum(len(r["nonkernel"]) for r in filtered)
    stats["tot_k"] = sum(len(r["kernel"]) for r in filtered)
    stats["g_nk"], stats["g_k"] = global_unique_counts(filtered)
    stats["is_historical"] = is_historical
    stats["mode"] = "historical" if is_historical else "today"
    stats["reporting_date"] = (target_dt.strftime("%Y-%m-%d") if is_historical
                               else datetime.now().strftime("%Y-%m-%d"))
    stats["lts_series"] = udata.lts_series
    stats["lts_matched"] = len(set(lts_hits))
    if has_series:
        stats["coverage"] = archive_date_coverage(stats["all_nk"], udata.archive, series)
    elif ubuntu_info:
        stats["coverage"] = ubuntu_date_coverage(stats["all_nk"], ubuntu_info)
    else:
        stats["coverage"] = None

    if as_json:
        sys.stdout.write(json.dumps(_memory_report_doc(series, stats), indent=2) + "\n")
        return

    _write_report_header(f"(Ubuntu Series: {series})", _rep_date_str(is_historical, target_dt))
    _write_memory_overall(series, stats, with_ubuntu)
    _write_per_ppa_breakdown(stats["per_ppa"], with_ubuntu=with_ubuntu)
    _write_overlap_section(stats["shared"])
    _maybe_write_report_csv(series, stats, with_ubuntu, udata)


def _load_csv_report_rows(csv_path, is_historical, target_dt):
    """Read a detailed CSV, returning (rows, scanned_series, date_ub_col).

    Rows are (record, ubuntu-date-column) tuples filtered to those that had
    arrived in the PPA by *target_dt* when reporting historically.
    """
    rows = []
    with open(csv_path, "r", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        scanned_series = _csv_scanned_series(reader.fieldnames)
        date_ub_col = None
        for col in reader.fieldnames or []:
            if "arrived in Ubuntu" in col:
                date_ub_col = col
        for r in reader:
            if not is_historical or _arrived_by(r.get("Date/Time arrived in PPA"), target_dt):
                rows.append((r, date_ub_col))
    return rows, scanned_series, date_ub_col


def _csv_rel_fn(udata, series, target_dt, is_historical, lts_hits=None):
    """Return (rel_fn, has_target_series) computing PPA-vs-archive comparison per CSV row.

    If *lts_hits* is a list, package names whose comparison matched via the
    LTS fallback series (udata.lts_series) rather than *series* are appended.
    """
    has_target_series = bool(udata.archive) and series in (udata.series_seen or [])
    lts_series = udata.lts_series
    markers = series_versions(series, lts_series)

    def _rel_for_row(r, u_col):
        p_ver = r.get("Version in PPA", "unknown")
        if is_historical:
            if has_target_series:
                u_ver, u_date_s, matched = archive_ver_date_with_fallback(
                    udata.archive, r["Package"], series, lts_series)
                u_date = parse_csv_date(u_date_s)
            else:
                u_ver = _csv_scanned_ubuntu_version(r)
                u_date = parse_csv_date(r.get(u_col)) if u_col else None
                matched = series if u_ver else None
            if u_date and u_date <= target_dt:
                if lts_hits is not None and matched and matched == lts_series and matched != series:
                    lts_hits.append(r["Package"])
                return version_rel_str(p_ver, u_ver, markers)
            return "PPA only"
        matched = r.get("Matched Ubuntu Series")
        if (lts_hits is not None and matched and matched not in ("none", "N/A")
                and matched == lts_series and matched != series):
            lts_hits.append(r["Package"])
        return r.get("Comparison (PPA vs Archive)") or version_rel_str(p_ver, _csv_scanned_ubuntu_version(r), markers)

    return _rel_for_row, has_target_series


def _write_csv_overall(series, stats):
    """Write the OVERALL METRICS block for a CSV-sourced report."""
    total = stats["total_nk"]
    labels = (
        ("Analyzed PPAs:", stats["analyzed_ppas"], None),
        ("Distinct Non-Kernel Packages:", total, None),
        ("Distinct Kernel Packages:", len(stats["kernel_names"]), None),
        (f"PPA older than archive ({series}):", stats["older"], "pct"),
        (f"PPA same as archive ({series}):", stats["same"], "pct"),
        (f"PPA newer than archive ({series}):", stats["newer"], "pct"),
        (f"PPA only (NOT in archive {series}):", stats["only"], "pct"),
    )
    sys.stdout.write("\n=== OVERALL METRICS ===\n\n")
    for label, value, kind in labels:
        if kind == "pct":
            pct = (value / total * 100) if total else 0
            sys.stdout.write(f"  {label:<36} {value:>5} ({pct:>5.1f}%)\n")
        else:
            sys.stdout.write(f"  {label:<36} {value:>5}\n")
    if stats.get("lts_series"):
        lts_val = stats.get("lts_matched", 0)
        pct = (lts_val / total * 100) if total else 0
        label = f"... of which via {stats['lts_series']} LTS fallback:"
        sys.stdout.write(f"  {label:<36} {lts_val:>5} ({pct:>5.1f}%)\n")
    if stats["is_historical"]:
        sys.stdout.write(_coverage_metric_line(stats["coverage"]) + "\n")


def _csv_report_doc(series, source, stats):
    """Build the JSON document for a CSV-sourced report."""
    return {
        "tool": APP_NAME,
        "tool_version": TOOL_VERSION,
        "execution_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "mode": stats["mode"],
        "reporting_date": stats["reporting_date"],
        "ubuntu_series": series,
        "lts_series": stats.get("lts_series"),
        "lts_matched": stats.get("lts_matched", 0),
        "source_csv": source,
        "analyzed_ppas": stats["analyzed_ppas"],
        "totals": {
            "non_kernel_distinct": stats["total_nk"],
            "kernel_distinct": len(stats["kernel_names"]),
            "ppa_older": stats["older"], "ppa_same": stats["same"],
            "ppa_newer": stats["newer"], "ppa_only": stats["only"],
        },
        "ubuntu_coverage": stats["coverage"],
        "per_ppa": stats["per_ppa"],
        "package_overlap": stats["shared"],
    }


def _report_from_csv(csv_path, series="stonking", target_date_str="today", as_json=False,
                     udata=None):
    """Format and print statistics loaded from a detailed CSV file as of target_date_str."""
    udata = udata or UbuntuData()
    target_dt = parse_target_date(target_date_str)
    is_historical = target_date_str not in ("today", "latest", None)
    if is_historical and not _has_ubuntu_dates_in_csv(csv_path):
        sys.stderr.write(_NO_UBUNTU_DATES_WARNING)

    rows, scanned_series, _ucol = _load_csv_report_rows(csv_path, is_historical, target_dt)
    lts_hits = []
    rel_fn, has_series = _csv_rel_fn(udata, series, target_dt, is_historical, lts_hits=lts_hits)
    if is_historical and not has_series and scanned_series and series != scanned_series:
        sys.stderr.write(_series_mismatch_note(series, scanned_series))
    if is_historical and not has_series and udata.lts_series:
        sys.stderr.write(
            f"NOTE: no multi-series archive snapshot is available, so the {udata.lts_series} "
            "LTS fallback cannot be applied retroactively for this historical report; only the "
            f"scanned series ({scanned_series or series}) is used. Re-run a scan (primary API) "
            "to capture multi-series data for accurate LTS fallback.\n"
        )

    stats = _aggregate_csv_items(rows, rel_fn)
    distinct = stats["distinct"]
    stats["older"], stats["same"], stats["newer"], stats["only"] = _rel_counts(distinct.values())
    stats["total_nk"] = len(distinct)
    stats["is_historical"] = is_historical
    stats["mode"] = "historical" if is_historical else "today"
    stats["reporting_date"] = (target_dt.strftime("%Y-%m-%d") if is_historical
                               else datetime.now().strftime("%Y-%m-%d"))
    stats["lts_series"] = udata.lts_series
    stats["lts_matched"] = len(set(lts_hits))
    if has_series:
        stats["coverage"] = archive_date_coverage(sorted(distinct), udata.archive, series)
    else:
        stats["coverage"] = _csv_ubuntu_coverage(csv_path)

    if as_json:
        sys.stdout.write(json.dumps(_csv_report_doc(series, os.path.basename(csv_path), stats),
                                    indent=2) + "\n")
        return

    _write_report_header(f"(Ubuntu Series: {series}, Source: {os.path.basename(csv_path)})",
                         _rep_date_str(is_historical, target_dt))
    _write_csv_overall(series, stats)
    _write_per_ppa_breakdown(stats["per_ppa"])
    _write_overlap_section(stats["shared"])
    _maybe_write_report_csv(series, stats, True, udata)


def get_last_n_quarters(n=4, now_dt=None, lts_override=None, lts_enabled=True):
    """Return list of dicts for the last *n* consecutive (complete) quarters before now_dt."""
    if now_dt is None:
        now_dt = datetime.now()
    year = now_dt.year
    month = now_dt.month
    curr_q = (month - 1) // 3 + 1
    q_list = []
    y, q = year, curr_q
    for _ in range(max(1, n)):
        q -= 1
        if q < 1:
            q = 4
            y -= 1
        q_list.append((y, q))
    q_list.reverse()

    quarters_info = []
    q_starts = {1: (1, 1), 2: (4, 1), 3: (7, 1), 4: (10, 1)}
    q_ends = {1: (3, 31), 2: (6, 30), 3: (9, 30), 4: (12, 31)}
    for y, q in q_list:
        m_start, d_start = q_starts[q]
        m_end, d_end = q_ends[q]
        end_dt = datetime(y, m_end, d_end, 23, 59, 59)
        quarters_info.append({
            "label": f"{y}Q{q}",
            "start_dt": datetime(y, m_start, d_start),
            "end_dt": end_dt,
            "series": get_devel_series_for_date(end_dt),
            "lts_series": (lts_override or get_latest_lts_series(end_dt)) if lts_enabled else None,
            "partial": False,
        })
    return quarters_info


def get_current_quarter_partial(now_dt=None, lts_override=None, lts_enabled=True):
    """Return a quarter-info dict for the current, still-in-progress quarter.

    Unlike get_last_n_quarters() (complete quarters only), this represents the
    quarter happening right now: its 'end' is the current moment, not the
    quarter's calendar end date, so the comparison reflects "status as of
    today" rather than a full quarter's worth of data. The label is bracketed
    (e.g. '[2026Q4]') to mark it as not yet complete.
    """
    if now_dt is None:
        now_dt = datetime.now()
    q = (now_dt.month - 1) // 3 + 1
    q_starts = {1: (1, 1), 2: (4, 1), 3: (7, 1), 4: (10, 1)}
    m_start, d_start = q_starts[q]
    start_dt = datetime(now_dt.year, m_start, d_start)
    return {
        "label": f"[{now_dt.year}Q{q}]",
        "start_dt": start_dt,
        "end_dt": now_dt,
        "series": get_devel_series_for_date(now_dt),
        "lts_series": (lts_override or get_latest_lts_series(now_dt)) if lts_enabled else None,
        "partial": True,
    }


def get_last_4_quarters(now_dt=None):
    """Backwards-compatible wrapper: the last 4 consecutive quarters."""
    return get_last_n_quarters(4, now_dt)


def _quarter_rows(csv_path, end_dt):
    """Read CSV (record, ubuntu-date-column) tuples for packages present by end_dt."""
    rows = []
    with open(csv_path, "r", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        date_ub_col = None
        for col in reader.fieldnames or []:
            if "arrived in Ubuntu" in col:
                date_ub_col = col
        for r in reader:
            p_date = parse_csv_date(r.get("Date/Time arrived in PPA"))
            if p_date is None or p_date <= end_dt:
                rows.append((r, date_ub_col))
    return rows


def _quarter_rel_fn(udata, series, end_dt, lts_series=None, lts_hits=None):
    """Return (rel_fn, has_series) computing the as-of-quarter comparison for a row.

    If *lts_hits* is a list, package names whose comparison matched via
    *lts_series* rather than *series* are appended to it.
    """
    has_series = bool(udata.archive) and series in (udata.series_seen or [])
    markers = series_versions(series, lts_series)

    def _rel(r, u_col):
        p_ver = r.get("Version in PPA", "unknown")
        if has_series:
            u_ver, u_date_s, matched = archive_ver_date_with_fallback(
                udata.archive, r["Package"], series, lts_series)
            u_date = parse_csv_date(u_date_s)
        else:
            u_ver = _csv_scanned_ubuntu_version(r)
            u_date = parse_csv_date(r.get(u_col)) if u_col else None
            matched = series if u_ver else None
        if u_date and u_date <= end_dt:
            if lts_hits is not None and matched and matched == lts_series and matched != series:
                lts_hits.append(r["Package"])
            return version_rel_str(p_ver, u_ver, markers)
        return "PPA only"

    return _rel, has_series


def _one_quarter_metrics(csv_path, q, udata):
    """Compute one quarter's unique-package statistics from a detailed CSV."""
    end_dt = q["end_dt"]
    series = q["series"]
    lts_series = q.get("lts_series")
    lts_hits = []
    rel_fn, has_series = _quarter_rel_fn(udata, series, end_dt, lts_series=lts_series, lts_hits=lts_hits)
    rows = _quarter_rows(csv_path, end_dt)
    nk_items = [it for it in rows if it[0]["Type"] == "non-kernel"]
    k_items = [it for it in rows if it[0]["Type"] == "kernel"]
    distinct = {}
    for r, u_col in nk_items:
        distinct.setdefault(r["Package"], rel_fn(r, u_col))
    counts = _rel_counts(distinct.values())
    return {
        "label": q["label"], "series": series, "lts_series": lts_series,
        "series_source": "archive" if has_series else "csv-approx",
        "end_dt_str": end_dt.strftime("%Y-%m-%d"), "total_nk": len(distinct),
        "c_older": counts[0], "c_same": counts[1], "c_newer": counts[2], "c_only": counts[3],
        "total_k": len({it[0]["Package"] for it in k_items}),
        "partial": q.get("partial", False),
        "start_dt_str": q["start_dt"].strftime("%Y-%m-%d") if q.get("start_dt") else None,
        "lts_matched": len(set(lts_hits)),
    }


def _quarter_metrics(csv_path, quarters, udata=None):
    """Compute per-quarter unique-package statistics from a detailed CSV.

    When multi-series archive data covers a quarter's development series, that
    series' real archive versions/dates are used; otherwise the CSV's scanned
    single-series columns are used as an approximation.
    """
    udata = udata or UbuntuData()
    return [_one_quarter_metrics(csv_path, q, udata) for q in quarters]


def _quarters_report_doc(csv_path, n, cov, q_metrics, include_current_quarter=False):
    """Build the JSON document for the N-quarter trend report."""
    return {
        "tool": APP_NAME,
        "tool_version": TOOL_VERSION,
        "execution_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "mode": "last_quarters",
        "quarters_count": n,
        "include_current_quarter": bool(include_current_quarter),
        "source_csv": os.path.basename(csv_path),
        "ubuntu_coverage": cov,
        "quarters": [
            {
                "quarter": m["label"],
                "partial": m["partial"],
                "period_start": m["start_dt_str"],
                "ubuntu_series": m["series"],
                "lts_series": m["lts_series"],
                "lts_matched": m["lts_matched"],
                "series_source": m["series_source"],
                "as_of_date": m["end_dt_str"],
                "distinct_non_kernel": m["total_nk"],
                "ppa_older": m["c_older"],
                "ppa_same": m["c_same"],
                "ppa_newer": m["c_newer"],
                "ppa_only": m["c_only"],
                "distinct_kernel": m["total_k"],
            }
            for m in q_metrics
        ],
    }


def _quarters_report_text(csv_path, n, cov, q_metrics, include_current_quarter=False):
    """Build the plain-text N-quarter trend report string."""
    hdr = (f"  {'Quarter':<10} | {'Ubuntu Series':<15} | {'Source':<11} | {'Non-Kernel':<10} | "
           f"{'PPA older':<9} | {'PPA same':<8} | {'PPA newer':<9} | {'PPA only':<8} | {'Kernel':<7}")
    mode_suffix = " + Current Quarter (in progress)" if include_current_quarter else ""
    lines = [
        "=" * 95,
        "REPORTING PHASE",
        f"(Mode: Last {n} Consecutive Quarters{mode_suffix}, Source: {os.path.basename(csv_path)})",
        f"Execution date: {datetime.now().strftime('%Y-%m-%d - %H:%M:%S')}",
        (f"Ubuntu arrival-date coverage: {cov['with_arrival_date']}/{cov['available_in_ubuntu']} "
         f"available ({cov['date_coverage_pct_of_available']:.1f}%)"),
        "Series source: 'archive' = multi-series snapshot; 'csv-approx' = scanned-series approximation",
        "Note: Base is always PPA package vs Ubuntu archive (PPA older / same / newer than archive)",
        "=" * 95,
        "",
        f"=== {n}-QUARTER TREND SUMMARY ===",
        "",
        hdr,
        "  " + "-" * (len(hdr) - 2),
    ]
    for m in q_metrics:
        lines.append(f"  {m['label']:<10} | {m['series']:<15} | {m['series_source']:<11} | "
                     f"{m['total_nk']:^10} | {m['c_older']:^9} | {m['c_same']:^8} | "
                     f"{m['c_newer']:^9} | {m['c_only']:^8} | {m['total_k']:^7}")
    partial_notes = [
        f"NOTE: {m['label']} is the current, ongoing quarter (not yet complete) "
        f"- covers {m['start_dt_str']} through {m['end_dt_str']} (today)."
        for m in q_metrics if m["partial"]
    ]
    if partial_notes:
        lines.append("")
        lines.extend(partial_notes)
    total_lts_matched = sum(m.get("lts_matched", 0) for m in q_metrics)
    if total_lts_matched:
        lines.append("")
        lines.append(
            f"NOTE: LTS fallback matches: {total_lts_matched} package/quarter comparison(s) "
            "matched only via that quarter's latest-LTS series (not in that quarter's devel "
            "series); per-quarter LTS series are in the JSON output (--json)."
        )
    lines.append("=" * 95)
    lines.append("")
    return "\n".join(lines) + "\n"


def _quarters_csv_rows(q_metrics):
    """Return (header, rows) for the quarterly trend table as CSV rows."""
    header = ["Quarter", "Ubuntu Series", "LTS Series", "Source", "Non-Kernel", "PPA older",
              "PPA same", "PPA newer", "PPA only", "Kernel", "Partial", "Period Start", "As Of Date"]
    rows = []
    for m in q_metrics:
        rows.append([
            m["label"], m["series"], m.get("lts_series") or "", m["series_source"], m["total_nk"],
            m["c_older"], m["c_same"], m["c_newer"], m["c_only"], m["total_k"],
            "yes" if m.get("partial") else "no", m.get("start_dt_str") or "", m["end_dt_str"],
        ])
    return header, rows


def write_quarters_csv(path, csv_path, n, q_metrics, include_current_quarter=False):
    """Write the N-quarter trend table (one row per quarter) as a CSV file."""
    header, rows = _quarters_csv_rows(q_metrics)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["Tool", f"{APP_NAME} {TOOL_VERSION}"])
        w.writerow(["Mode", f"last {n} quarters" + (" + current quarter (in progress)"
                                                   if include_current_quarter else "")])
        w.writerow(["Source CSV", os.path.basename(csv_path)])
        w.writerow([])
        w.writerow([f"{n}-QUARTER TREND SUMMARY"] + [""] * (len(header) - 1))
        w.writerow(header)
        w.writerows(rows)


def build_last_quarters_report(csv_path, n=4, outdir=".", write_files=True, as_json=False,
                               include_current_quarter=False, lts_override=None, lts_enabled=True):
    """Build and print an N-quarter comparison report from a detailed CSV file.

    Loads the latest multi-series archive side-car (if any) from *outdir* so each
    quarter can be compared against its own development series when covered.
    When *include_current_quarter* is set, one extra row is appended for the
    current, still-in-progress quarter (labeled '[YYYYQN]'; see
    get_current_quarter_partial()). Unless *lts_enabled* is False, each quarter
    also falls back to its own latest-LTS release (or *lts_override* if given)
    for packages not found in its devel series.
    """
    quarters = get_last_n_quarters(n, lts_override=lts_override, lts_enabled=lts_enabled)
    n = len(quarters)
    if include_current_quarter:
        quarters = quarters + [get_current_quarter_partial(
            lts_override=lts_override, lts_enabled=lts_enabled)]
    cov = _csv_ubuntu_coverage(csv_path)

    if not _has_ubuntu_dates_in_csv(csv_path):
        sys.stderr.write(_NO_UBUNTU_DATES_WARNING)

    archive, series_seen = load_latest_archive_map(outdir)
    udata = UbuntuData(archive=archive, series_seen=series_seen)
    q_metrics = _quarter_metrics(csv_path, quarters, udata)

    if as_json:
        out = json.dumps(
            _quarters_report_doc(csv_path, n, cov, q_metrics, include_current_quarter),
            indent=2) + "\n"
        sys.stdout.write(out)
        if write_files:
            report_path = os.path.join(outdir, "pe-ppa-package-report_lastquarters.json")
            with open(report_path, "w", encoding="utf-8") as fh:
                fh.write(out)
            sys.stderr.write(f"Wrote quarterly JSON report: {report_path}\n")
        return out

    out = _quarters_report_text(csv_path, n, cov, q_metrics, include_current_quarter)
    sys.stdout.write(out)
    if write_files:
        report_path = os.path.join(outdir, "pe-ppa-package-report_lastquarters.txt")
        with open(report_path, "w", encoding="utf-8") as fh:
            fh.write(out)
        sys.stderr.write(f"Wrote quarterly report: {report_path}\n")
        csv_report_path = os.path.join(outdir, QUARTERS_CSV_NAME)
        write_quarters_csv(csv_report_path, csv_path, n, q_metrics, include_current_quarter)
        sys.stderr.write(f"Wrote quarterly CSV report: {csv_report_path}\n")
    return out


def _maybe_write_report_csv(series, stats, with_ubuntu, udata):
    """Write the report CSV (overall metrics + per-PPA breakdown) unless files are off.

    The report's CLI args (outdir / --no-files) are carried on *udata* via the
    'report_args' field; nothing is written when they are absent (library use).
    """
    args = getattr(udata, "report_args", None)
    if not args or getattr(args, "no_files", False):
        return None
    os.makedirs(args.outdir, exist_ok=True)
    path = os.path.join(args.outdir, REPORT_CSV_NAME.format(
        timestamp=datetime.now().strftime("%Y%m%d_%H:%M:%S")))
    write_report_csv(path, series, stats, stats["per_ppa"], with_ubuntu,
                     mode=stats.get("mode"), reporting_date=stats.get("reporting_date"),
                     lts_series=stats.get("lts_series"))
    sys.stderr.write(f"Wrote report CSV: {path}\n")
    return path


def run_report_phase(args, results=None, ubuntu_info=None):
    """Calculate and print statistics for analyzed PPA data."""
    csv_files = sorted(glob.glob(os.path.join(args.outdir, "pe-ppa-package-details_*.csv")))
    latest_csv = csv_files[-1] if csv_files else None
    as_json = bool(getattr(args, "json", False))
    archive, series_seen = load_latest_archive_map(args.outdir)
    lts_enabled = not getattr(args, "no_lts_fallback", False)
    lts_override = getattr(args, "lts_series", None)

    if getattr(args, "lastyear", False):
        if not latest_csv:
            sys.exit("ERROR: no scan data files found in " + os.path.abspath(args.outdir) + " for --lastyear report.")
        sys.stderr.write(f"Loading report data for quarterly report from CSV: {latest_csv}\n")
        return build_last_quarters_report(
            latest_csv, n=getattr(args, "quarters_n", 4),
            outdir=args.outdir, write_files=not args.no_files, as_json=as_json,
            include_current_quarter=getattr(args, "include_current_quarter", False),
            lts_override=lts_override, lts_enabled=lts_enabled)

    target_date_str = getattr(args, "report", "today") or "today"
    target_dt = parse_target_date(target_date_str)

    if getattr(args, "ubuntu_series", None):
        series = args.ubuntu_series
    else:
        series = get_devel_series_for_date(target_dt)

    lts_series = _resolved_lts_series(args, target_dt)

    scan_series = str(getattr(args, "ubuntu_series", None)
                      or get_devel_series_for_date(datetime.now()) or _static_devel_series())

    if results is not None:
        udata = UbuntuData(info=ubuntu_info, archive=archive, series_seen=series_seen,
                           scan_series=scan_series, lts_series=lts_series,
                           report_args=args)
        return _report_from_in_memory(results, series=series,
                                      target_date_str=target_date_str, as_json=as_json, udata=udata)

    if not latest_csv:
        sys.exit("ERROR: no scan data files found in " + os.path.abspath(args.outdir) + " for report phase.")
    sys.stderr.write(f"Loading report data from latest CSV: {latest_csv}\n")
    udata = UbuntuData(archive=archive, series_seen=series_seen, scan_series=scan_series,
                       lts_series=lts_series, report_args=args)
    return _report_from_csv(latest_csv, series=series,
                            target_date_str=target_date_str, as_json=as_json, udata=udata)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def _exit_code(skipped):
    """Map skipped PPAs to a process exit code (archived skips are not failures)."""
    if any(reason != "archived" for _, reason in skipped):
        return EXIT_PARTIAL
    return EXIT_OK


def render_and_write(args, results, skipped, now=None, lp=None, ubuntu_info=None):
    """Render results (table or JSON) to stdout and optionally write the files."""
    table_str, tot_nk, tot_k = build_table(results)
    series = str(getattr(args, "ubuntu_series", None) or get_devel_series_for_date(datetime.now()) or _static_devel_series())
    lts_series = _resolved_lts_series(args)
    ubuntu_source = "local-csv" if getattr(args, "test", False) else "none"
    archive_map = {}

    if ubuntu_info is None and not getattr(args, "no_ubuntu_check", False):
        all_nk = sorted({pkg for r in results for pkg in r["nonkernel"]})
        if lts_series and lts_series != series:
            LOG.info("Checking Ubuntu archive (%s, LTS fallback: %s) availability for %d "
                     "non-kernel packages...", series, lts_series, len(all_nk))
        else:
            LOG.info("Checking Ubuntu archive (%s) availability for %d non-kernel packages...",
                     series, len(all_nk))
        meta_holder = {}
        ubuntu_info = check_ubuntu_availability(all_nk, series=series, lts_series=lts_series,
                                                lp=lp, meta=meta_holder)
        ubuntu_source = meta_holder.get("ubuntu_source", "none")
        archive_map = meta_holder.get("archive_map") or {}

    if args.json:
        json.dump(build_json(results, skipped, args, ubuntu_info=ubuntu_info), sys.stdout, indent=2)
        sys.stdout.write("\n")
        notes = sys.stderr
    else:
        print(table_str)
        print(f"\nTOTAL unique non-kernel packages: {tot_nk}  |  kernel-related: {tot_k}")
        if args.global_unique:
            g_nk, g_k = global_unique_counts(results)
            print(f"Distinct across ALL PPAs (each counted once): {g_nk} non-kernel  |  kernel-related: {g_k}")
        if ubuntu_info:
            all_nk = sorted({pkg for r in results for pkg in r["nonkernel"]})
            avail_count = sum(1 for p in all_nk if ubuntu_info.get(p, {}).get("available"))
            print(f"In Ubuntu {series}: {avail_count}/{len(all_nk)} distinct non-kernel packages")
        notes = sys.stdout

    if not args.no_files:
        os.makedirs(args.outdir, exist_ok=True)
        csv_details_name, meta_name, archive_name, txt_name = get_output_filenames(now=now)
        csv_details_path = os.path.join(args.outdir, csv_details_name)
        meta_path = os.path.join(args.outdir, meta_name)
        archive_path = os.path.join(args.outdir, archive_name)
        txt_path = os.path.join(args.outdir, txt_name)
        write_details_csv(csv_details_path, results, ubuntu_info=ubuntu_info, series=series,
                          markers=series_versions(series, lts_series))
        write_scan_meta(meta_path, build_scan_meta(
            results, skipped, ubuntu_info, series, ubuntu_source, args, archive_map=archive_map))
        wrote = [csv_details_path, meta_path]
        if archive_map:
            write_archive_map(archive_path, archive_map, series)
            wrote.append(archive_path)
        with open(txt_path, "w", encoding="utf-8") as fh:
            fh.write(build_txt(results, skipped, table_str, args, ubuntu_info=ubuntu_info))
        wrote.append(txt_path)
        print("\nWrote: " + "\n       ".join(wrote), file=notes)

    return ubuntu_info


def load_local_scan_results(outdir="."):
    """Load local scan data from the latest pe-ppa-package-details_*.csv file.

    Returns (results, ubuntu_info, latest_csv_path).
    Raises FileNotFoundError if no local CSV file is found.
    """
    pattern = os.path.join(outdir, "pe-ppa-package-details_*.csv")
    files = sorted(glob.glob(pattern))
    if not files:
        raise FileNotFoundError(f"no local scan CSV files found in '{os.path.abspath(outdir)}'")

    latest_csv = files[-1]
    results_dict = {}
    ubuntu_info = {}

    with open(latest_csv, "r", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        ver_col = None
        date_col = None
        for col in reader.fieldnames or []:
            if col.startswith("Version in ") and col != "Version in PPA":
                ver_col = col
            if col.startswith("Date/Time arrived in Ubuntu") or col.startswith("Date/Time arrived in "):
                if "PPA" not in col:
                    date_col = col

        for r in reader:
            spec = r["PPA"]
            pkg = r["Package"]
            p_type = r["Type"]
            p_ver = r.get("Version in PPA", "unknown")
            p_date = r.get("Date/Time arrived in PPA", "none")

            if spec not in results_dict:
                results_dict[spec] = {
                    "spec": spec,
                    "label": spec,
                    "private": "(private)" in spec.lower(),
                    "archived": "(archived)" in spec.lower(),
                    "nonkernel": [],
                    "kernel": [],
                    "borderline": [],
                    "versions": {},
                    "dates": {},
                }

            entry = results_dict[spec]
            entry["versions"][pkg] = p_ver
            entry["dates"][pkg] = p_date
            if p_type == "kernel":
                entry["kernel"].append(pkg)
            else:
                entry["nonkernel"].append(pkg)
                if ver_col and ver_col in r:
                    u_ver = r[ver_col]
                    u_date = r.get(date_col) if date_col else None
                    avail = u_ver not in ("none", "N/A", "", None)
                    matched = r.get("Matched Ubuntu Series")
                    ubuntu_info[pkg] = {
                        "available": avail,
                        "version": u_ver if avail else None,
                        "date_published": u_date if avail else None,
                        "component": "main" if avail else None,
                        "matched_series": (matched if avail and matched not in (None, "", "none")
                                          else None),
                    }

    results = list(results_dict.values())
    for r in results:
        r["borderline"] = [n for n in r["nonkernel"] if BORDERLINE_RE.search(n)]

    return results, ubuntu_info, latest_csv


def main(argv):
    """Run the scan and/or report phases based on command line flags."""
    sys.stderr.write(f"{os.path.basename(__file__)} v{TOOL_VERSION}\n")
    args = parse_args(argv)
    configure_logging(quiet=args.quiet, verbose=args.verbose)

    run_scan = args.scan or args.all or (not args.scan and not args.report and not args.all)
    run_report = bool(args.report) or args.lastyear or args.all or (not args.scan and not args.report and not args.all)

    results = None
    skipped = []
    ubuntu_info = None

    if run_scan:
        scan_series = getattr(args, "ubuntu_series", None) or get_devel_series_for_date(datetime.now()) or _static_devel_series()
        exec_date = datetime.now().strftime("%Y-%m-%d - %H:%M:%S")
        sys.stdout.write("\n" + "=" * 95 + "\n")
        sys.stdout.write("GATHERING PHASE\n")
        sys.stdout.write(f"(Ubuntu Series: {scan_series})\n")
        sys.stdout.write(f"Execution date: {exec_date}\n")
        sys.stdout.write("=" * 95 + "\n\n")

        if args.test:
            try:
                results, local_ub_info, latest_csv = load_local_scan_results(args.outdir)
                csv_filename = os.path.basename(latest_csv)
                LOG.info("Started in test mode, using last CSV file content (%s) as "
                         "input, not scanning Launchpad for latest data.", csv_filename)
                if not args.no_ubuntu_check and local_ub_info:
                    ubuntu_info = local_ub_info
            except FileNotFoundError as exc:
                sys.exit(f"ERROR: {exc}")
        else:
            if args.ppas:
                ppa_list = args.ppas.split(",")
            else:
                try:
                    ppa_list = load_ppa_list(args.ppas_file)
                except OSError as exc:
                    sys.exit(f"ERROR: could not read PPA list file {args.ppas_file!r}: {exc}")
            if args.extra_ppas:
                ppa_list = ppa_list + args.extra_ppas.split(",")
            try:
                specs = [normalize_ppa(s) for s in ppa_list if s.strip()]
            except ValueError as exc:
                sys.exit(f"ERROR: {exc}")
            if not specs:
                sys.exit("ERROR: no PPAs to analyze")

            lp = login(args)
            results, skipped = analyze(lp, specs, args.include_archived)
            if not results:
                LOG.warning("No PPAs could be analyzed.")
                return EXIT_NO_RESULTS

        ubuntu_info = render_and_write(args, results, skipped, lp=None if args.test else lp, ubuntu_info=ubuntu_info)

    if run_report:
        run_report_phase(args, results=results, ubuntu_info=ubuntu_info)

    return _exit_code(skipped)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
