# pe-ppa-package-stats

Count the source packages published across a set of Launchpad PPAs — collapsing
duplicate versions/series, excluding kernel-related packages, skipping archived
PPAs, and (optionally) reading **private** PPAs via authenticated access.

It prints a summary table and writes report files:

- `pe-ppa-package-details_YYYYMMDD_HH:MM:SS.csv` — single detailed row-per-package CSV (PPA, package name, type, PPA version, Ubuntu release version, comparison status).
- `pe-ppa-package-counts_YYYYMMDD_HH:MM:SS.txt` — summary table + full package version lists + notes.
- `pe-ppa-package-meta_YYYYMMDD_HH:MM:SS.json` — metadata side-car (provenance/quality).
- `pe-ppa-package-archive_YYYYMMDD_HH:MM:SS.json` — multi-series archive snapshot (only when the primary Launchpad API path captured it; see below).
- `pe-ppa-package-report_YYYYMMDD_HH:MM:SS.csv` — the REPORTING PHASE numbers as CSV: the OVERALL METRICS
  (metric, count, percentage) followed by the PER-PPA BREAKDOWN (counts and percentages per PPA).
- `pe-ppa-package-report_lastquarters.csv` — the quarterly trend table (one row per quarter), written by `--lastyear` / `--last-n-quarters`.

## Features

- Dedupes by source package name (versions/series counted once).
- Excludes kernel packages (`^(linux($|-)|flash-kernel($|-))`); keeps and flags
  borderline kernel-module builders (e.g. `nvidia-graphics-drivers-*`, `*-modules`).
- Skips archived PPAs (detected via `displayname`, not the misleading `status`).
- Reads private PPAs through cached Launchpad OAuth (read-only).
- `--global-unique` and JSON output report the **distinct** package count across
  all PPAs (the table TOTAL is additive and double-counts shared packages).
- `--json` for machine-readable output; meaningful exit codes for CI.
- Every run prints the script name and tool version as the very first console
  line (to stderr, so `--json` output on stdout stays clean), e.g.
  `pe_ppa_package_stats.py v0.5.2`.
- PPA-vs-archive version comparisons ignore PPA rebuild-suffix markers (e.g.
  `~ppa3`, `~rtxspark2`, `-ppa3`), so a package rebuilt for the PPA with no
  real content change compares as "PPA same", not "PPA newer".
- Package comparisons also fall back to the latest Ubuntu **LTS** release when
  a package isn't in the devel series (on by default; see below).

## How it works

The tool runs up to two phases — a **GATHERING** (scan) phase and a
**REPORTING** phase — selected by the CLI flags (`-s/--scan`, `-r/--report`,
`-a/--all`; with no phase flag it runs both):

```text
                 $ ./pe_ppa_package_stats.py [flags]
                                |
                                v
                        +----------------+
                        |   parse_args   |
                        +----------------+
                                |
                  decide which phases to run from the flags:
             -s/--scan    -r/--report    -a/--all    (no flag = both)
                                |
        run_scan? ----yes-------+
                                |
                                v
   +===================================================================+
   |  GATHERING PHASE  (scan)                                          |
   +===================================================================+
                                |
                 --test ?  --yes-->  load newest local *_details.csv
                                |     (reuse a prior scan, no network)
                                no
                                v
                 login( --anonymous | cached Launchpad OAuth )
                                |
                                v
                 analyze PPAs
                   - dedupe by source-package name
                   - split kernel vs non-kernel
                   - skip archived / no-access PPAs
                                |
                                v
                 check Ubuntu archive availability  (per package)
                   1) Launchpad REST API  -> version + publish date
                        (also captures the multi-series archive_map)
                   2) rmadison CLI        -> version only  (fallback)
                   3) web madison API     -> version only  (fallback)
                                |
                                v
                 write timestamped outputs to --outdir:
                   *_details.csv     *_counts.txt
                   *_meta.json       *_archive.json  (only if API captured)
                                |
        run_report? ---yes------+
                                |
                                v
   +===================================================================+
   |  REPORTING PHASE  (report)                                        |
   +===================================================================+
                                |
                                v
                 load newest local *_details.csv
                        + newest *_archive.json (if present)
                                |
                                v
                 pick mode:
                   -r                    -> status as of today
                   -r=YYYYMMDD           -> historical (auto dev series)
                   --lastyear            -> last 4 quarters trend
                   --last-n-quarters N   -> last N quarters trend
                   -icq                  -> (+ one more row: current, in-progress quarter)
                                |
                                v
                 compare PPA vs Ubuntu archive, per source package:
                   PPA older | PPA same | PPA newer | PPA only
                 dedupe by name; per-PPA + distinct totals; date coverage
                                |
                                v
                 emit report:  formatted text   (or --json)
                                |
                                v
          exit code: 0 = ok | 1 = nothing analyzed | 2 = some PPAs skipped
```

## Report CSV

Besides the console output, the report phase writes
`pe-ppa-package-report_<timestamp>.csv` next to the scan files (same `--outdir`,
suppressed by `--no-files`):

```text
Tool,pe-ppa-package-stats 0.5.2
Ubuntu Series,tenacious
LTS Fallback Series,resolute
Mode,today
Reporting Date,2026-12-07

OVERALL METRICS,,
Metric,Count,Percentage
Analyzed PPAs,13,
...
PPA same as archive (tenacious),35,15.7
...

PER-PPA BREAKDOWN,,,,,,,,,,
PPA,Non-Kernel,Kernel,PPA older,PPA same,PPA newer,PPA only,PPA older %,PPA same %,PPA newer %,PPA only %
canonical-nvidia/rtx-spark,43,2,3,35,3,2,7.0,81.4,7.0,4.7
...
```

The numbers come from the same data the text report is printed from, so they
always match it. The first block is one row per metric with its share of the
distinct non-kernel packages; the second is one row per PPA with raw counts and
each comparison's share of that PPA's own non-kernel packages. A `-r=YYYYMMDD`
report adds a `Mode` of `historical` and the matching reporting date.

The quarterly reports (`--lastyear`, `--last-n-quarters`, optionally with
`-icq`) write the same table as `pe-ppa-package-report_lastquarters.csv`, one
row per quarter.

## Ubuntu archive lookups & historical accuracy

Package availability in the Ubuntu archive is checked in three tiers:

1. **Launchpad REST API** (primary) — resilient (per-package retries; a single
   slow request never aborts the batch). Returns version **and publication
   date**, which is what enables accurate historical / quarterly reporting.
2. **`rmadison` CLI** (fallback) — version + availability only, **no dates**.
3. **web madison API** (fallback) — version + availability only, **no dates**.

The fallbacks are fine for the default "status as of today" report, but they do
**not** provide archive publication dates. If the primary path succeeds for most
packages but a few individual queries fail, only those are re-queried via the
fallbacks and merged in, so the dates for the rest are preserved. If a scan
falls back entirely, historical (`-r=YYYYMMDD`) and quarterly (`--lastyear`)
reports cannot confirm when a package entered the archive, so archive-present
packages collapse into `PPA only`; the tool then prints a clear **WARNING** and
you should re-run a scan (primary API) to capture the dates.

Every scan also writes a small **metadata side-car**
(`pe-ppa-package-meta_*.json`) recording the tool version, the Ubuntu series,
which tier produced the data (`ubuntu_source`), package totals, and the
arrival-date coverage — so report consumers can judge data provenance/quality.

When the primary Launchpad API path is used, the scan additionally writes an
**archive side-car** (`pe-ppa-package-archive_*.json`) capturing, at no extra
cost, each package's version and publication date **for every Ubuntu series**
(not just the one scanned). Historical (`-r=YYYYMMDD`) and quarterly reports
load the latest archive side-car and compare each package against its own
development series when that series is covered. If a requested report series is
**not** covered by the snapshot (e.g. an older CSV scanned only one series), the
report falls back to the scanned-series columns as an approximation and prints a
clear **series-mismatch NOTE**; the quarterly table's `Source` column marks each
quarter as `archive` (exact) or `csv-approx` (approximated) accordingly.

## Latest-LTS fallback

A package not published in the devel/target series is also checked against the
**latest Ubuntu LTS release** (e.g. `resolute`) before being reported as
`PPA only` — on by default. The LTS release is auto-detected per report date
(the LTS that was actually current as of that date, so a 2023 historical report
correctly falls back to `jammy`, not today's `resolute`), or set explicitly with
`--lts-series SERIES`; disable the fallback entirely with `--no-lts-fallback`.

This uses data that's already being fetched for free: the primary Launchpad
REST API tier queries every series a package is published in in a single call,
so no extra API cost is incurred for the common case. Only the `rmadison`/web
madison fallback tiers (used when the primary tier degrades) need one extra,
bounded query round for the LTS series.

Full transparency into which series actually matched:

- The **CSV** gets an extra `Matched Ubuntu Series` column.
- The **text report**'s per-package lines show e.g.
  `(PPA: 1.0-1 | resolute [LTS fallback]: 0.9-1 [PPA newer])` instead of the
  usual `(PPA: 1.0-1 | tenacious: ...)`, and the `UBUNTU ARCHIVE AVAILABILITY`
  section adds an `... of which matched only via the <LTS> LTS fallback` line.
- **JSON** output gets a top-level `lts_series` field and a per-package
  `matched_series` field (in `ubuntu_availability`); the quarterly JSON gets
  `lts_series`/`lts_matched` per quarter.

**Series detection and offline behavior.** The current development series and
the latest LTS are always looked up live from Launchpad (once per run, then
reused). If Launchpad is not reachable, the built-in `UBUNTU_SERIES_TIMELINE`
is used as a last resort and a warning says exactly what was assumed, e.g.:

```text
WARNING: Launchpad not reachable (TimeoutError: The read operation timed out); assuming the latest LTS is 'resolute' (from the built-in series list, which may be outdated; use --lts-series to override).
WARNING: Launchpad not reachable (TimeoutError: The read operation timed out); assuming the current Ubuntu development series is 'tenacious' (from the built-in series list, which may be outdated; use --ubuntu-series to override).
```

Launchpad's API is sometimes slow, so each lookup is retried (3 attempts, 15s timeout) before it counts as a failure, and the warning names the actual reason. Per-package archive queries use a 20s timeout with 3 attempts; if some still fail, the scan prints how many and why (e.g. `TimeoutError x6, HTTPError: HTTP Error 503 x2`), and any package that could not be checked at all is called out explicitly instead of silently counting as "PPA only". Each warning is shown once per run. Historical dates never warn, since past
releases don't change. Passing `--ubuntu-series` / `--lts-series` (or
`--no-lts-fallback`) skips the lookup entirely. When a new Ubuntu series is
opened or released, update `UBUNTU_SERIES_TIMELINE` so the offline assumption
stays close to reality (a unit test checks the table stays consistent).

Historical/quarterly reports built from a detailed CSV need the
`pe-ppa-package-archive_*.json` multi-series side-car (written automatically
whenever the primary API tier succeeds) to apply the LTS fallback
retroactively; without it, a clear NOTE explains that only the originally
scanned series could be used.

## PPA rebuild-suffix normalization

PPAs often rebuild a package unchanged from the archive (or from upstream) and
tag the rebuild with a suffix, e.g. `1.2.3-1~ppa3`, `1.2.3-1~rtxspark2`, or
`1.2.3-1-ppa3` — the generic `~ppaN`/`-ppaN` marker, or an archive-specific
`~<name>N` one. `compare_versions()` strips any such trailing marker (including
chained ones, e.g. `~rtxspark2~jammy1`) via `PPA_SUFFIX_RE` before comparing a
PPA version against the Ubuntu archive version, so an unchanged rebuild reports
as `PPA same` rather than `PPA newer`. Only the *comparison* is affected; the
raw version string is still what's displayed/stored everywhere (CSV, text
report, JSON).

Ubuntu/Debian version strings are varied and some real markers superficially
resemble a PPA suffix (see the
[official version-string format reference](https://ubuntu.com/project/docs/how-ubuntu-is-made/concepts/version-strings/)),
so `PPA_SUFFIX_RE` is deliberately narrow — it only strips a marker that:

- follows a literal `~` (never a bare `ubuntuN`/`buildN`/`maysyncN`/`willsyncN`
  suffix, which are glued on with no separator),
- contains no `.` (so dotted per-release/SRU markers like `~22.04.1` or
  `~ubuntu0.22.04.1` are never touched), and
- isn't a known pre-release/git-snapshot tag (`~pre1`, `~rc1`,
  `~git20260716.cab005e`, etc.).

### Backport markers of the compared series (`~26.04.1`)

Packages backported to a release carry the Ubuntu "backport from devel" marker
`~YY.MM.N` (e.g. `13.4.92-0ubuntu1~26.04.1~rtxspark1`). Because `~` sorts before
everything, strict dpkg ordering calls that *older* than the archive's plain
`13.4.92-0ubuntu1`, although it is the same package content. So a trailing
`~YY.MM` / `~YY.MM.N` is also ignored — but **only for the release versions of
the series actually being compared against**: the devel/target series and the
LTS fallback series. It is resolved dynamically from the series list, so it
follows the comparison: `~26.04.N` for resolute, `~24.04.N` for noble (e.g. an
older quarter or `--lts-series=noble`), `~28.04.N` once a 28.04 LTS is in play.
A marker for any other release stays real version content (your `3.1-1ubuntu2~22.04.1`
is only reduced when 22.04 is compared against), and `--no-lts-fallback` drops
the LTS series' marker from the set. Quarterly reports apply this per quarter,
using that quarter's own devel/LTS series. The text report states which markers
were ignored.

`StripPpaSuffixTests.test_leaves_official_ubuntu_examples_alone` runs every
version string from that reference page through `strip_ppa_suffix()` and
asserts none of them are altered, including the "backport from devel" example
`3.1-1ubuntu2~22.04.1`.

## Requirements

- Python 3.8+
- [`launchpadlib`](https://launchpad.net/launchpadlib) ≥ 1.10

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Authenticated (also reads private PPAs). First run prints an authorization URL,
# then caches the token under ~/.cache/pe-ppa-package-stats/ for subsequent runs:
./pe_ppa_package_stats.py <user>

# Public PPAs only, no auth, custom PPA list:
./pe_ppa_package_stats.py --anonymous --ppas=ubuntu-xilinx/default,ubuntu-xilinx/sdk

# Add a PPA on top of the ppas.conf list instead of replacing it:
./pe_ppa_package_stats.py <user> --extra-ppas=ubuntu-xilinx/kria

# Write report files to a specific directory:
./pe_ppa_package_stats.py <user> --outdir=/tmp/report

# Print the distinct-across-all-PPAs count as well:
./pe_ppa_package_stats.py <user> --global-unique

# Quarterly trend, plus the current (still in-progress) quarter as an extra row:
./pe_ppa_package_stats.py --lastyear -icq

# Machine-readable JSON on stdout (files still written unless --no-files):
./pe_ppa_package_stats.py <user> --json > counts.json
```

### The PPA list (`ppas.conf`)

The PPAs to analyze (used whenever `--ppas` is not given) live in a plain-text
config file, **`ppas.conf`**, next to the script: one `owner/archive` per line,
blank lines and `#` comments ignored. Edit that file to add/remove PPAs — no
need to touch the script. Override its location with `--ppas-file PATH`, or
add PPAs on top of whichever list is in effect with `--extra-ppas`.

**Which PPAs belong in the list:** take them from the maintained PPA overview
document (Canonical; opens with your work account):
<https://docs.google.com/document/d/1l-8axM_-HKXEO3h86P1V3bcTbeId-Wu9J-uak8VCZn8>.
Copy the `owner/archive` pairs from there into `ppas.conf`. That
document is not publicly readable, so the script cannot fetch the list itself:
`ppas.conf` has to be kept in sync with it by hand.

### Options

| Option | Description |
| --- | --- |
| `-s`, `--scan` | Run scan phase: query PPAs and write timestamped data files. |
| `-r [YYYYMMDD]`, `--report[=YYYYMMDD]` | Run report phase: print statistics as of today, or historical status as of `YYYYMMDD` (e.g. `-r=20260101`); automatically uses the Ubuntu release in development on that date unless `--ubuntu-series` is specified. |
| `--lastyear`, `--last-year` | Quarterly report comparing the last 4 consecutive quarters (shorthand for `--last-n-quarters 4`). |
| `--last-n-quarters N` | Quarterly report comparing the last `N` consecutive quarters. |
| `-icq`, `--include-current-quarter` | Add one extra row for the current, still-in-progress quarter on top of `--lastyear`/`--last-year` or `--last-n-quarters` (implies `--lastyear` if neither is given). Labeled `[YYYYQN]` and covers the quarter's start date through today, e.g. `2026-10-01` through `2026-12-03`. |
| `-a`, `--all` | Run scan phase followed by report phase (default behavior). |
| `-t`, `--test` | Test mode: reuse latest local CSV scan data instead of querying Launchpad. |
| `LP_USER` | Launchpad user to authenticate as (required unless `--anonymous` or `--report`). |
| `--ppas owner/archive,...` | Comma-separated PPAs to analyze (overrides the `ppas.conf` list). Accepts `owner/archive` or full PPA URLs. |
| `--extra-ppas owner/archive,...` | Comma-separated PPAs to add on top of the list in use (the `ppas.conf` list, or `--ppas` if given). |
| `--ppas-file PATH` | Plain-text PPA list to use instead of `--ppas` (default: `ppas.conf` next to the script). |
| `--anonymous` | Query anonymously (public PPAs only; private ones are skipped). |
| `--outdir DIR` | Directory for the output files (default: current directory). |
| `--no-files` | Only print to stdout; do not write the csv/txt/json files. |
| `--include-archived` | Also include PPAs whose display name says `(archived)`. |
| `--ubuntu-series SERIES` | Ubuntu release series to check package availability against (default: automatically determined for the report date, e.g. `stonking`, `resolute`, `plucky`, `noble`). |
| `--no-ubuntu-check` | Skip checking package availability in the Ubuntu archive. |
| `--lts-series SERIES` | Ubuntu LTS release to fall back to when a package isn't in `--ubuntu-series` (default: automatically determined for the report date). |
| `--no-lts-fallback` | Only check `--ubuntu-series`; don't fall back to the latest LTS. |
| `--global-unique` | Also print the count of packages unique across ALL PPAs. |
| `--json` | Emit machine-readable JSON to stdout instead of tables (works for the scan phase and for report/historical/quarterly reports). |
| `--credentials-file PATH` | Where to cache/load the OAuth token. |
| `--service-root ROOT` | Launchpad service root (default: `production`). |
| `--quiet` | Only log warnings/errors (suppress per-PPA scan progress). |
| `--verbose` | Log extra detail, such as retried network calls. |
| `-h`, `--help` | Show help and exit (also lists the current `ppas.conf` contents). |

Network calls to Launchpad during the scan phase (archive lookup,
published-sources fetch) are retried automatically (3 attempts, exponential
backoff) before a PPA is reported as failed.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success. |
| `1` | Nothing could be analyzed (no PPAs, or all lookups failed). |
| `2` | Finished, but one or more PPAs were skipped/failed for a reason other than being archived (e.g. a private PPA queried anonymously). |

## Private PPAs (authentication)

Private PPAs need a Launchpad OAuth token tied to a user with read access. The
script automates the two-phase OAuth flow on first use and caches the token at
`~/.cache/pe-ppa-package-stats/credentials-<user>.txt` (chmod 600); later runs reuse
it without prompting. See `instruction_PE-PPA-stats.md` §8 for details and the
manual flow.

## Development

```bash
pip install -r dev-requirements.txt                # pyflakes + pylint (pinned)
python3 -m unittest test_pe_ppa_package_stats -v   # run the tests
python3 -m pyflakes pe_ppa_package_stats.py test_pe_ppa_package_stats.py
python3 -m pylint pe_ppa_package_stats.py test_pe_ppa_package_stats.py
```

The tests use small fakes in place of `launchpadlib`, so they need no network
access. Both the script and the tests are kept at pylint 10/10 (via the
committed `.pylintrc`, which formalizes the agreed style exceptions — long
help/report literals and deliberate lazy imports — and sets design limits that
match the single-file CLI's shape).

## Files

| File | Purpose |
| --- | --- |
| `pe_ppa_package_stats.py` | The CLI tool. |
| `ppas.conf` | The PPA list analyzed by default (one `owner/archive` per line); kept in sync by hand with the [PPA overview document](https://docs.google.com/document/d/1l-8axM_-HKXEO3h86P1V3bcTbeId-Wu9J-uak8VCZn8). |
| `test_pe_ppa_package_stats.py` | Unit tests (stdlib `unittest`). |
| `.pylintrc` | Pylint configuration keeping both files at 10/10. |
| `requirements.txt` | Runtime dependency pin. |
| `dev-requirements.txt` | Lint/test toolchain pins (pyflakes, pylint). |
| `instruction_PE-PPA-stats.md` | Full runbook (rules, method, edge cases, OAuth). |
| `TODOs.md` | Deferred work items (e.g. point-in-time archive history). |
| `LICENSE` | GNU GPL v3.0. |
| `README.md` | This file. |

> The generated `pe-ppa-package-*` scan/report files (CSV/JSON/TXT) are output and
> intentionally git-ignored.

## License

This project is licensed under the **GNU General Public License v3.0** — see the
[`LICENSE`](LICENSE) file for the full text.
