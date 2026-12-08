#!/usr/bin/python3
"""Unit tests for pe_ppa_package_stats.py.

These exercise the pure logic (kernel filtering, PPA-spec parsing, table/JSON
rendering, global-unique counting, exit codes) using small fakes in place of
launchpadlib, so the tests need no network access. Importing the module is
side-effect free because all program flow lives under main()/__main__.

Run with either:
    python3 -m unittest test_pe_ppa_package_stats -v
    python3 test_pe_ppa_package_stats.py
"""

# The fixture classes deliberately mirror launchpadlib's camelCase API and are
# self-descriptive, and a few tests reach into module-private helpers on purpose.
# pylint: disable=missing-class-docstring, missing-function-docstring, too-few-public-methods, invalid-name, protected-access

import io
import json
import unittest
from contextlib import redirect_stderr

import pe_ppa_package_stats as pps


# --- Fakes standing in for launchpadlib objects ----------------------------
class FakePub:
    def __init__(self, name, version="1.0-1"):
        self.source_package_name = name
        self.source_package_version = version


class FakeArchive:
    def __init__(self, displayname="Test PPA", private=False, names=()):
        self.displayname = displayname
        self.private = private
        self._names = list(names)

    def getPublishedSources(self, **_kwargs):
        return [FakePub(n) for n in self._names]


class FakeArchives:
    def __init__(self, mapping):
        self._mapping = mapping

    def getByReference(self, reference):
        return self._mapping.get(reference)


class FakeLP:
    def __init__(self, mapping):
        self.archives = FakeArchives(mapping)


def make_lp(specs_to_archive):
    """Build a FakeLP keyed by the ~owner/ubuntu/archive references."""
    mapping = {}
    for spec, archive in specs_to_archive.items():
        owner, name = spec.split("/", 1)
        mapping[f"~{owner}/ubuntu/{name}"] = archive
    return FakeLP(mapping)


def analyze_quiet(lp, specs, include_archived=False):
    """Run pps.analyze with stderr (progress/warnings) suppressed."""
    with redirect_stderr(io.StringIO()):
        return pps.analyze(lp, specs, include_archived)


class KernelRegexTests(unittest.TestCase):
    def test_kernel_names_match(self):
        for name in ("linux", "linux-foo", "linux-meta-nvidia-6.17",
                     "flash-kernel", "flash-kernel-tools"):
            self.assertTrue(pps.KERNEL_RE.match(name), name)

    def test_non_kernel_names_do_not_match(self):
        for name in ("linuxfoo", "flash-kernelish", "nvidia-graphics-drivers-580",
                     "gstreamer", "xilinx-vcu-modules"):
            self.assertIsNone(pps.KERNEL_RE.match(name), name)


class NormalizePpaTests(unittest.TestCase):
    def test_owner_archive(self):
        self.assertEqual(pps.normalize_ppa("me/ppa"), "me/ppa")

    def test_tilde_prefix(self):
        self.assertEqual(pps.normalize_ppa("~me/ppa"), "me/ppa")

    def test_reference_form(self):
        self.assertEqual(pps.normalize_ppa("~me/ubuntu/ppa"), "me/ppa")

    def test_full_url(self):
        url = "https://launchpad.net/~me/+archive/ubuntu/ppa"
        self.assertEqual(pps.normalize_ppa(url), "me/ppa")

    def test_invalid_raises(self):
        with self.assertRaises(ValueError):
            pps.normalize_ppa("not-a-valid-ppa-spec")


class StripPpaSuffixTests(unittest.TestCase):
    def test_strips_generic_tilde_marker(self):
        self.assertEqual(pps.strip_ppa_suffix("1.2.3-1~rtxspark2"), "1.2.3-1")
        self.assertEqual(pps.strip_ppa_suffix("1.2.3-1~ppa3"), "1.2.3-1")

    def test_strips_hyphen_ppa_marker(self):
        self.assertEqual(pps.strip_ppa_suffix("1.2.3-1-ppa3"), "1.2.3-1")

    def test_strips_chained_markers(self):
        self.assertEqual(pps.strip_ppa_suffix("1.0-1~rtxspark2~jammy1"), "1.0-1")

    def test_is_case_insensitive(self):
        self.assertEqual(pps.strip_ppa_suffix("1.0-1~RTXSPARK5"), "1.0-1")
        self.assertEqual(pps.strip_ppa_suffix("1.0-1-PPA7"), "1.0-1")

    def test_leaves_real_version_content_alone(self):
        self.assertEqual(pps.strip_ppa_suffix("1.2.3-1ubuntu5"), "1.2.3-1ubuntu5")
        self.assertEqual(pps.strip_ppa_suffix("2.0~rc1-1"), "2.0~rc1-1")
        self.assertEqual(pps.strip_ppa_suffix("2.0~beta2"), "2.0~beta2")
        self.assertEqual(pps.strip_ppa_suffix("1.0-1"), "1.0-1")

    def test_leaves_unknown_alone(self):
        self.assertEqual(pps.strip_ppa_suffix("unknown"), "unknown")

    def test_leaves_official_ubuntu_examples_alone(self):
        # Every version string appearing in Ubuntu's official version-string
        # format reference (examples + "Table of examples"):
        # https://ubuntu.com/project/docs/how-ubuntu-is-made/concepts/version-strings/
        # None of these are PPA rebuilds, so none must be touched.
        official_examples = [
            "9.7-3ubuntu2", "2.0-2ubuntu1", "2.0-2ubuntu2", "2.0-3build2",
            "2.0-2build1", "2.0-2build2", "2.0build1", "2.0ubuntu.build1",
            "2.1ubuntu", "2.0-3", "2.0-1maysync1", "2.0-1ubuntu1willsync1",
            "2.0-1willsync1", "3.1-2ubuntu1", "1:8.0.4+dfsg-1ubuntu1",
            "1:7.0+dfsg-7ubuntu14", "3.1-0ubuntu1", "3.1~pre1-0ubuntu1",
            "3.1~git20260716.cab005e-0ubuntu1", "3.1+git20260716.d00dad5-0ubuntu1",
            "2.0-2ubuntu0.1", "2.0-2ubuntu0.2", "2.0-2ubuntu2.1",
            "2.0-2ubuntu0.25.04.1", "2.0-2ubuntu0.24.04.1", "3.1-0ubuntu0.22.04.1",
            "3.1-1ubuntu2~22.04.1", "3.1-2~ubuntu0.22.04.1", "3.1~ubuntu0.22.04.1",
            "2.0ubuntu1", "2.0ubuntu0.1", "2ubuntu1", "2ubuntu2", "2.0ubuntu",
            "2.66+ubuntu24.04", "2.66+ubuntu24.04.1", "2.67+ubuntu24.04",
            "2.67+ubuntu25.04", "2.66+ubuntu25.04", "2.66+ubuntu25.04.1",
            "2.66+ubuntu25.04.2", "3.1+really2.0-2ubuntu2",
            "7.91+dfsg1+really7.80+dfsg1-1ubuntu1",
            "7.91+dfsg1+really7.80+dfsg1-1ubuntu0.1",
            "7.91+dfsg1+really7.80+dfsg1-1", "6.6-1", "6.7-1", "6.7-1build1",
            "6.7-1ubuntu1", "6.7-2", "6.7-2ubuntu1", "6.7-2ubuntu2",
            "6.7-2ubuntu3", "6.7-2ubuntu2.1", "2.1-0ubuntu1", "2.1-0ubuntu2",
            "2.1-0willsync1", "2.2-1", "2.0-1ubuntu1", "3.0-1", "3.0-1ubuntu1",
            "3.0+really2.0-1ubuntu1", "3.1-1",
        ]
        for version in official_examples:
            self.assertEqual(pps.strip_ppa_suffix(version), version, version)


class LtsSeriesTests(unittest.TestCase):
    def test_is_lts(self):
        for v in ("22.04", "24.04", "26.04"):
            self.assertTrue(pps.is_lts(v), v)
        for v in ("23.04", "25.04", "22.10", "26.10", None, "", "22.4"):
            self.assertFalse(pps.is_lts(v), v)

    def test_get_latest_lts_series_picks_most_recent_released(self):
        from datetime import datetime
        from unittest.mock import patch
        # Pin to the static timeline so this is deterministic regardless of
        # live network access / real-world data beyond it.
        with patch.object(pps, "_fetch_series_timeline", return_value=pps.UBUNTU_SERIES_TIMELINE):
            # As of today (well after resolute's release), resolute is the latest LTS.
            self.assertEqual(pps.get_latest_lts_series(datetime(2026, 12, 4)), "resolute")
            # Before resolute released, noble was still the latest LTS.
            self.assertEqual(pps.get_latest_lts_series(datetime(2024, 6, 1)), "noble")

    def test_get_latest_lts_series_is_newest_released_lts(self):
        from datetime import datetime
        from unittest.mock import patch
        # Older LTS releases (focal, jammy, noble) must never win over the newest
        # released one (resolute), and an LTS still in development (28.04, release
        # date unknown -> 9999-12-31) must not be picked before it is released.
        timeline = [
            ("focal", "20.04", "2019-10-18", "2020-04-23"),
            ("jammy", "22.04", "2021-10-15", "2022-04-21"),
            ("noble", "24.04", "2023-10-23", "2024-04-25"),
            ("resolute", "26.04", "2025-10-09", "2026-04-23"),
            ("tenacious", "26.10", "2026-04-24", "2026-10-22"),
            ("future-lts", "28.04", "2027-10-01", "9999-12-31"),
        ]
        with patch.object(pps, "_fetch_series_timeline", return_value=timeline):
            self.assertEqual(pps.get_latest_lts_series(datetime(2026, 12, 4)), "resolute")
            self.assertEqual(pps.get_latest_lts_series(), "resolute")
            # Unsorted input order must not matter either.
            with patch.object(pps, "_fetch_series_timeline", return_value=list(reversed(timeline))):
                self.assertEqual(pps.get_latest_lts_series(datetime(2026, 12, 4)), "resolute")
            # As of a date before jammy's release, focal really was the latest LTS.
            self.assertEqual(pps.get_latest_lts_series(datetime(2021, 1, 1)), "focal")

    def test_get_latest_lts_series_static_fallback_is_resolute(self):
        from datetime import datetime
        from unittest.mock import patch
        # Offline (static timeline) fallback also yields resolute for today.
        with patch.object(pps, "_fetch_series_timeline", return_value=pps.UBUNTU_SERIES_TIMELINE):
            self.assertEqual(pps.get_latest_lts_series(datetime(2026, 12, 4)), "resolute")

    def test_get_latest_lts_series_none_before_any_lts(self):
        from datetime import datetime
        from unittest.mock import patch
        with patch.object(pps, "_fetch_series_timeline", return_value=pps.UBUNTU_SERIES_TIMELINE):
            self.assertIsNone(pps.get_latest_lts_series(datetime(2021, 1, 1)))

    def test_resolved_lts_series_honors_override_and_disable(self):
        args = pps.parse_args(["tester"])
        args.lts_series = None
        args.no_lts_fallback = False
        self.assertEqual(pps._resolved_lts_series(args), pps.get_latest_lts_series())

        args.lts_series = "jammy"
        self.assertEqual(pps._resolved_lts_series(args), "jammy")

        args.no_lts_fallback = True
        self.assertIsNone(pps._resolved_lts_series(args))

    def test_archive_ver_date_with_fallback(self):
        archive = {
            "pkg-a": {"tenacious": {"version": "2.0", "date": "2026-01-01 10:00:00"}},
            "pkg-b": {"resolute": {"version": "1.0", "date": "2025-06-01 10:00:00"}},
        }
        # Found directly in the primary series.
        self.assertEqual(
            pps.archive_ver_date_with_fallback(archive, "pkg-a", "tenacious", "resolute"),
            ("2.0", "2026-01-01 10:00:00", "tenacious"))
        # Not in the primary series, but found via the LTS fallback.
        self.assertEqual(
            pps.archive_ver_date_with_fallback(archive, "pkg-b", "tenacious", "resolute"),
            ("1.0", "2025-06-01 10:00:00", "resolute"))
        # Not in either.
        self.assertEqual(
            pps.archive_ver_date_with_fallback(archive, "pkg-c", "tenacious", "resolute"),
            (None, None, None))
        # No LTS series configured: behaves like archive_ver_date().
        self.assertEqual(
            pps.archive_ver_date_with_fallback(archive, "pkg-b", "tenacious", None),
            (None, None, None))

    def test_lts_cli_flags(self):
        a = pps.parse_args(["tester"])
        self.assertIsNone(a.lts_series)
        self.assertFalse(a.no_lts_fallback)
        a2 = pps.parse_args(["tester", "--lts-series=jammy", "--no-lts-fallback"])
        self.assertEqual(a2.lts_series, "jammy")
        self.assertTrue(a2.no_lts_fallback)

    def test_quarterly_report_lts_fallback(self):
        import csv
        import os
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "pe-ppa-package-details_20260810_120000.csv")
            with open(csv_path, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["PPA", "Package", "Type", "Version in PPA", "Date/Time arrived in PPA",
                           "Version in Ubuntu stonking", "Date/Time arrived in Ubuntu stonking",
                           "Comparison (PPA vs Archive)"])
                w.writerow(["ppa1", "pkg-a", "non-kernel", "1.0", "2025-01-01 10:00:00",
                           "2.0", "2025-02-01 10:00:00", "PPA older"])
            # Determine the actual devel series this quarter will resolve to, so the
            # archive side-car covers it (making has_series True) alongside the LTS
            # series that actually carries pkg-a's only publication.
            devel_series = pps.get_last_n_quarters(1, lts_override="jammy")[0]["series"]
            archive = {
                "pkg-a": {"jammy": {"version": "0.5", "date": "2022-01-01 10:00:00"}},
                "_sentinel": {devel_series: {"version": "9.9", "date": "2020-01-01 10:00:00"}},
            }
            pps.write_archive_map(
                os.path.join(tmpdir, "pe-ppa-package-archive_20260810_120000.json"),
                archive, "stonking")
            with io.StringIO() as buf, redirect_stderr(io.StringIO()):
                with redirect_stdout(buf):
                    pps.build_last_quarters_report(
                        csv_path, n=1, outdir=tmpdir, write_files=False,
                        lts_override="jammy", as_json=True)
                doc = json.loads(buf.getvalue())
            q = doc["quarters"][0]
            self.assertEqual(q["lts_series"], "jammy")
            self.assertEqual(q["lts_matched"], 1)
            self.assertEqual(q["ppa_newer"], 1)

            with io.StringIO() as buf, redirect_stderr(io.StringIO()):
                with redirect_stdout(buf):
                    pps.build_last_quarters_report(
                        csv_path, n=1, outdir=tmpdir, write_files=False, lts_enabled=False)
                out = buf.getvalue()
            self.assertNotIn("LTS fallback", out)


class SeriesLookupTests(unittest.TestCase):
    """Live-first series lookup with a warned, offline static fallback."""

    SERIES_JSON = json.dumps({"entries": [
        {"name": "noble", "version": "24.04", "date_created": "2023-10-23T00:00:00+00:00",
         "datereleased": "2024-04-25T00:00:00+00:00"},
        {"name": "resolute", "version": "26.04", "date_created": "2025-10-09T00:00:00+00:00",
         "datereleased": "2026-04-23T00:00:00+00:00"},
        {"name": "nextdevel", "version": "27.04", "date_created": "2026-10-15T00:00:00+00:00",
         "datereleased": None},
    ]}).encode("utf-8")
    UBUNTU_JSON = json.dumps(
        {"current_series_link": "https://api.launchpad.net/1.0/ubuntu/nextdevel"}).encode("utf-8")

    def setUp(self):
        from unittest.mock import patch
        pps._reset_series_caches()
        self.addCleanup(pps._reset_series_caches)
        sleeper = patch.object(pps.time, "sleep")      # keep retry backoff instant
        self.sleep_mock = sleeper.start()
        self.addCleanup(sleeper.stop)

    def _online(self, calls):
        def fake_urlopen(req, timeout=None):  # pylint: disable=unused-argument
            calls.append(req.full_url)
            url = req.full_url
            if url.endswith("/ubuntu/series"):
                return io.BytesIO(self.SERIES_JSON)
            return io.BytesIO(self.UBUNTU_JSON)
        return fake_urlopen

    @staticmethod
    def _offline(calls):
        def fake_urlopen(req, timeout=None):  # pylint: disable=unused-argument
            calls.append(req.full_url)
            raise OSError("network unreachable")
        return fake_urlopen

    def test_online_uses_live_data_without_warning(self):
        from datetime import datetime
        from unittest.mock import patch
        calls = []
        with patch.object(pps.urllib.request, "urlopen", side_effect=self._online(calls)):
            with self.assertNoLogs(pps.LOG, level="WARNING"):
                self.assertEqual(pps.get_current_devel_series(), "nextdevel")
                self.assertEqual(pps.get_latest_lts_series(datetime(2026, 12, 4)), "resolute")

    def test_lookups_are_cached_per_run(self):
        from datetime import datetime
        from unittest.mock import patch
        calls = []
        with patch.object(pps.urllib.request, "urlopen", side_effect=self._online(calls)):
            for _ in range(3):
                pps.get_current_devel_series()
                pps.get_latest_lts_series(datetime(2026, 12, 4))
        # one call for the devel series, one for the series list - not one per use.
        self.assertEqual(len(calls), 2)

    def test_offline_latest_lts_warns_once_naming_the_assumed_series(self):
        from unittest.mock import patch
        calls = []
        with patch.object(pps.urllib.request, "urlopen", side_effect=self._offline(calls)):
            with self.assertLogs(pps.LOG, level="WARNING") as cm:
                first = pps.get_latest_lts_series()
                second = pps.get_latest_lts_series()
        self.assertEqual(first, "resolute")
        self.assertEqual(second, "resolute")
        self.assertEqual(len(cm.records), 1)
        msg = cm.records[0].getMessage()
        self.assertIn("Launchpad not reachable", msg)
        self.assertIn("'resolute'", msg)
        self.assertIn("--lts-series", msg)

    def test_offline_historical_lts_does_not_warn(self):
        from datetime import datetime
        from unittest.mock import patch
        with patch.object(pps.urllib.request, "urlopen", side_effect=self._offline([])):
            with self.assertNoLogs(pps.LOG, level="WARNING"):
                self.assertEqual(pps.get_latest_lts_series(datetime(2024, 6, 1)), "noble")

    def test_offline_devel_series_is_not_the_stale_hardcoded_name(self):
        from unittest.mock import patch
        with patch.object(pps.urllib.request, "urlopen", side_effect=self._offline([])):
            with self.assertLogs(pps.LOG, level="WARNING") as cm:
                devel = pps.get_current_devel_series()
                pps.get_current_devel_series()
        self.assertEqual(devel, pps._static_devel_series())
        self.assertEqual(devel, "tenacious")
        self.assertEqual(len(cm.records), 1)
        self.assertIn("--ubuntu-series", cm.records[0].getMessage())

    def test_transient_timeout_is_retried_and_does_not_warn(self):
        # Launchpad is sometimes slow: one timeout must not make us give up on it.
        from unittest.mock import patch
        calls = []
        online = self._online(calls)
        state = {"failed": False}

        def flaky(req, timeout=None):
            if not state["failed"]:
                state["failed"] = True
                raise TimeoutError("The read operation timed out")
            return online(req, timeout=timeout)

        with patch.object(pps.urllib.request, "urlopen", side_effect=flaky):
            with self.assertNoLogs(pps.LOG, level="WARNING"):
                self.assertEqual(pps.get_current_devel_series(), "nextdevel")
        self.sleep_mock.assert_called()          # it backed off before retrying

    def test_warning_names_the_reason_launchpad_could_not_be_used(self):
        from unittest.mock import patch
        with patch.object(pps.urllib.request, "urlopen",
                          side_effect=TimeoutError("The read operation timed out")):
            with self.assertLogs(pps.LOG, level="WARNING") as cm:
                pps.get_current_devel_series()
                pps.get_latest_lts_series()
        text = " ".join(r.getMessage() for r in cm.records)
        self.assertIn("TimeoutError", text)
        self.assertIn("timed out", text)

    def test_each_lookup_is_retried_before_giving_up(self):
        from unittest.mock import patch
        calls = []
        with patch.object(pps.urllib.request, "urlopen", side_effect=self._offline(calls)):
            with self.assertLogs(pps.LOG, level="WARNING"):
                pps.get_latest_lts_series()
        self.assertEqual(len(calls), pps.SERIES_LOOKUP_ATTEMPTS)

    def test_summarize_failures_groups_by_reason(self):
        results = {
            "a": {"error": "TimeoutError: timed out"},
            "b": {"error": "TimeoutError: timed out"},
            "c": {"error": "HTTPError: HTTP Error 503: Service Unavailable"},
            "d": {},
        }
        text = pps._summarize_failures(results, ["a", "b", "c", "d"])
        self.assertTrue(text.startswith("TimeoutError: timed out x2"))
        self.assertIn("HTTPError: HTTP Error 503: Service Unavailable x1", text)
        self.assertIn("unknown error x1", text)

    def test_unrecoverable_rest_failures_are_reported_not_hidden(self):
        from unittest.mock import patch
        primary = ({"a": {"available": False, "version": None, "date_published": None,
                          "component": None, "matched_series": None,
                          "error": "TimeoutError: timed out"}},
                   ["a"], {})
        err = io.StringIO()
        with patch.object(pps, "_check_ubuntu_via_launchpadlib", return_value=primary):
            with patch.object(pps, "_requery_failed", return_value={}):
                with redirect_stderr(err):
                    res = pps.check_ubuntu_availability(["a"], series="stonking")
        self.assertFalse(res["a"]["available"])
        self.assertIn("could not be recovered via fallback", err.getvalue())
        self.assertIn("TimeoutError: timed out x1", err.getvalue())

    def test_static_table_is_consistent(self):
        # Exactly one open-ended (current) series, and no gaps/overlaps in the table.
        open_ended = [s for s in pps.UBUNTU_SERIES_TIMELINE if s[3] == "9999-12-31"]
        self.assertEqual(len(open_ended), 1)
        ordered = sorted(pps.UBUNTU_SERIES_TIMELINE, key=lambda s: s[2])
        for prev, nxt in zip(ordered, ordered[1:]):
            self.assertLessEqual(prev[3], nxt[2], f"{prev[0]} overlaps {nxt[0]}")

    def test_explicit_overrides_never_touch_the_network(self):
        from unittest.mock import patch
        args = pps.parse_args(["tester", "--lts-series=noble", "--ubuntu-series=stonking"])
        with patch.object(pps.urllib.request, "urlopen",
                          side_effect=AssertionError("network must not be used")):
            self.assertEqual(pps._resolved_lts_series(args), "noble")

    def test_no_lts_fallback_never_touches_the_network(self):
        from unittest.mock import patch
        args = pps.parse_args(["tester", "--no-lts-fallback"])
        with patch.object(pps.urllib.request, "urlopen",
                          side_effect=AssertionError("network must not be used")):
            self.assertIsNone(pps._resolved_lts_series(args))


class BackportMarkerTests(unittest.TestCase):
    """Dynamic '~YY.MM[.N]' backport-marker stripping for the series compared against."""

    TIMELINE = pps.UBUNTU_SERIES_TIMELINE + [
        ("futurelts", "28.04", "2027-10-15", "9999-12-31")]

    def _patched_timeline(self):
        from unittest.mock import patch
        return patch.object(pps, "_fetch_series_timeline", return_value=self.TIMELINE)

    def test_strips_marker_of_the_series_in_play(self):
        n = pps.normalize_version
        self.assertEqual(n("13.4.92-0ubuntu1~26.04.1~rtxspark1", ("26.04",)), "13.4.92-0ubuntu1")
        self.assertEqual(n("1.0-1~26.04", ("26.04",)), "1.0-1")                  # bare ~26.04
        self.assertEqual(n("1.0-1~26.04.1.2", ("26.04",)), "1.0-1")              # multi-part N
        self.assertEqual(n("1.0-1~rtxspark1~26.04.1", ("26.04",)), "1.0-1")      # either order
        self.assertEqual(n("1.0-1~24.04.3", ("24.04",)), "1.0-1")                # noble
        self.assertEqual(n("1.0-1~28.04.2", ("28.04",)), "1.0-1")                # future LTS
        self.assertEqual(n("1.0-1~26.04.1", ("26.04", "27.04")), "1.0-1")        # several series

    def test_keeps_markers_of_other_releases(self):
        n = pps.normalize_version
        self.assertEqual(n("1.0-1~24.04.3", ("26.04",)), "1.0-1~24.04.3")
        self.assertEqual(n("1.0-1~28.04.2", ()), "1.0-1~28.04.2")
        self.assertEqual(n("1.0~26.040", ("26.04",)), "1.0~26.040")              # not the same release
        self.assertEqual(n("1.0-1ubuntu0.26.04.1", ("26.04",)), "1.0-1ubuntu0.26.04.1")  # SRU, no '~'

    def test_ubuntu_doc_examples_stay_untouched_unless_that_series_is_compared(self):
        # "3.1-1ubuntu2~22.04.1" is a valid version; it is only reduced when 22.04 is
        # actually one of the series being compared against.
        for version in ("3.1-1ubuntu2~22.04.1", "3.1-2~ubuntu0.22.04.1", "3.1~ubuntu0.22.04.1",
                        "3.1-0ubuntu0.22.04.1", "2.67+ubuntu24.04", "2.0-2ubuntu0.25.04.1"):
            self.assertEqual(pps.normalize_version(version, ("26.04", "27.04")), version)
        self.assertEqual(pps.normalize_version("3.1-1ubuntu2~22.04.1", ("22.04",)), "3.1-1ubuntu2")
        # the other documented backport form is a different marker and is not touched
        self.assertEqual(pps.normalize_version("3.1-2~ubuntu0.22.04.1", ("22.04",)), "3.1-2~ubuntu0.22.04.1")

    def test_rel_str_uses_markers_for_the_comparison(self):
        ppa, archive = "13.4.92-0ubuntu1~26.04.1~rtxspark1", "13.4.92-0ubuntu1"
        self.assertEqual(pps.version_rel_str(ppa, archive), "PPA older")          # strict dpkg
        self.assertEqual(pps.version_rel_str(ppa, archive, ("26.04",)), "PPA same")
        self.assertEqual(pps.version_rel_str(ppa, archive, ("24.04",)), "PPA older")
        # real differences are still detected once the marker is ignored
        self.assertEqual(pps.version_rel_str("0.30-2ubuntu0.1~rtxspark1", "0.30-2", ("26.04",)), "PPA newer")
        self.assertEqual(pps.version_rel_str("1.0-1~26.04.1", "1.0-2", ("26.04",)), "PPA older")

    def test_series_versions_is_resolved_dynamically(self):
        with self._patched_timeline():
            self.assertEqual(pps.series_versions("resolute"), ("26.04",))
            self.assertEqual(pps.series_versions("tenacious", "resolute"), ("26.04", "27.04"))
            self.assertEqual(pps.series_versions("noble", "futurelts"), ("24.04", "28.04"))
            self.assertEqual(pps.series_versions("resolute", "no-such-series", None, ""), ("26.04",))
            self.assertEqual(pps.series_versions(), ())

    def test_scan_csv_and_text_report_use_the_compared_series(self):
        import tempfile
        lp = make_lp({"me/ppa": FakeArchive(names=["a"])})
        results, skipped = analyze_quiet(lp, ["me/ppa"])
        results[0]["versions"]["a"] = "2.0-1~26.04.1~rtxspark1"
        ubuntu_info = {"a": {"available": True, "version": "2.0-1", "date_published": "2026-01-01 00:00:00",
                             "matched_series": "tenacious"}}
        with self._patched_timeline():
            markers = pps.series_versions("tenacious", "resolute")
            with tempfile.NamedTemporaryFile(mode="w+", delete=False, suffix=".csv") as tmp:
                pps.write_details_csv(tmp.name, results, ubuntu_info=ubuntu_info,
                                      series="tenacious", markers=markers)
            with open(tmp.name, "r", encoding="utf-8") as fh:
                self.assertIn("2.0-1~26.04.1~rtxspark1,none,2.0-1,2026-01-01 00:00:00,PPA same,tenacious", fh.read())

            args = pps.parse_args(["tester", "--ubuntu-series=tenacious", "--lts-series=resolute"])
            table, _, _ = pps.build_table(results)
            txt = pps.build_txt(results, skipped, table, args, ubuntu_info=ubuntu_info)
            self.assertIn("a  (PPA: 2.0-1~26.04.1~rtxspark1 | tenacious: 2.0-1 [PPA same])", txt)

            # With the LTS fallback disabled only tenacious (27.04) is compared, so a
            # ~26.04.1 backport marker is real version content again.
            args = pps.parse_args(["tester", "--ubuntu-series=tenacious", "--no-lts-fallback"])
            txt = pps.build_txt(results, skipped, table, args, ubuntu_info=ubuntu_info)
            self.assertIn("[PPA older]", txt)

    def test_report_phase_comparison_strips_marker_of_lts_series(self):
        with self._patched_timeline():
            udata = pps.UbuntuData(
                info={"a": {"available": True, "version": "2.0-1", "matched_series": "tenacious"}},
                lts_series="resolute")
            rel_fn, _ = pps._memory_rel_fn(udata, "tenacious", None, False)
            self.assertEqual(rel_fn("a", "2.0-1~26.04.1~rtxspark1"), "PPA same")
            # without an LTS series in play (--no-lts-fallback) the marker is not stripped
            udata = udata._replace(lts_series=None)
            rel_fn, _ = pps._memory_rel_fn(udata, "tenacious", None, False)
            self.assertEqual(rel_fn("a", "2.0-1~26.04.1~rtxspark1"), "PPA older")

    def test_quarterly_comparison_follows_each_quarters_own_series(self):
        # A noble-era quarter strips ~24.04.N; a resolute-era one strips ~26.04.N.
        archive = {"pkg": {"noble": {"version": "1.0-1", "date": "2024-05-01 00:00:00"},
                           "resolute": {"version": "1.0-1", "date": "2026-05-01 00:00:00"}}}
        udata = pps.UbuntuData(archive=archive, series_seen=["noble", "resolute"])
        row = {"Package": "pkg", "Version in PPA": "1.0-1~24.04.2"}
        from datetime import datetime
        with self._patched_timeline():
            rel_noble, _ = pps._quarter_rel_fn(udata, "noble", datetime(2025, 1, 1), lts_series="noble")
            rel_resolute, _ = pps._quarter_rel_fn(udata, "resolute", datetime(2026, 12, 1), lts_series="resolute")
            self.assertEqual(rel_noble(row, None), "PPA same")
            self.assertEqual(rel_resolute(row, None), "PPA older")


class LoadPpaListTests(unittest.TestCase):
    def test_parses_comments_and_blank_lines(self):
        import os
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as fh:
            fh.write("# header comment\n\nme/one\n  me/two  # inline comment\n\n")
            path = fh.name
        try:
            self.assertEqual(pps.load_ppa_list(path), ["me/one", "me/two"])
        finally:
            os.remove(path)

    def test_missing_file_raises_oserror(self):
        with self.assertRaises(OSError):
            pps.load_ppa_list("/nonexistent/ppas.conf")

    def test_help_and_config_point_to_the_ppa_overview_document(self):
        from contextlib import redirect_stdout
        # --help (module docstring + epilog) and the ppas.conf header comment name
        # the document the PPA list is maintained in.
        buf = io.StringIO()
        with redirect_stdout(buf), self.assertRaises(SystemExit):
            pps.parse_args(["--help"])
        self.assertEqual(buf.getvalue().count(pps.PPA_OVERVIEW_URL), 2)
        with open(pps.default_ppa_config_path(), encoding="utf-8") as fh:
            conf = fh.read()
        self.assertTrue(any(line.lstrip().startswith("#") and pps.PPA_OVERVIEW_URL in line
                            for line in conf.splitlines()), "URL must sit on a comment line")
        # Below the header comment, no PPA entry may carry the URL.
        entries = [ln.split("#", 1)[0].strip() for ln in conf.splitlines()]
        self.assertFalse(any(pps.PPA_OVERVIEW_URL in e for e in entries))

    def test_default_config_path_is_ppas_conf_next_to_script(self):
        import os
        path = pps.default_ppa_config_path()
        self.assertEqual(os.path.basename(path), "ppas.conf")
        self.assertEqual(os.path.dirname(path), os.path.dirname(os.path.abspath(pps.__file__)))


class WithRetriesTests(unittest.TestCase):
    def test_succeeds_without_retry(self):
        calls = []

        def func():
            calls.append(1)
            return "ok"

        with redirect_stderr(io.StringIO()):
            result = pps.with_retries(func, "test", attempts=3, base_delay=0)
        self.assertEqual(result, "ok")
        self.assertEqual(len(calls), 1)

    def test_retries_then_succeeds(self):
        attempts = {"n": 0}

        def func():
            attempts["n"] += 1
            if attempts["n"] < 2:
                raise RuntimeError("boom")
            return "ok"

        err = io.StringIO()
        with redirect_stderr(err):
            result = pps.with_retries(func, "test", attempts=3, base_delay=0)
        self.assertEqual(result, "ok")
        self.assertEqual(attempts["n"], 2)
        self.assertIn("retrying", err.getvalue())

    def test_raises_after_exhausting_attempts(self):
        def func():
            raise RuntimeError("boom")

        with redirect_stderr(io.StringIO()):
            with self.assertRaises(RuntimeError):
                pps.with_retries(func, "test", attempts=2, base_delay=0)


class AnalyzeTests(unittest.TestCase):
    def test_kernel_split_and_dedup(self):
        lp = make_lp({"me/ppa": FakeArchive(
            names=["alpha", "alpha", "linux-foo", "flash-kernel", "beta"])})
        results, skipped = analyze_quiet(lp, ["me/ppa"])
        self.assertEqual(skipped, [])
        r = results[0]
        self.assertEqual(r["nonkernel"], ["alpha", "beta"])
        self.assertEqual(r["kernel"], ["flash-kernel", "linux-foo"])

    def test_archived_skipped_by_default(self):
        lp = make_lp({"me/old": FakeArchive(
            displayname="Old PPA (archived)", names=["x"])})
        results, skipped = analyze_quiet(lp, ["me/old"])
        self.assertEqual(results, [])
        self.assertEqual(skipped, [("me/old", "archived")])

    def test_archived_included_when_requested(self):
        lp = make_lp({"me/old": FakeArchive(
            displayname="Old PPA (archived)", names=["x"])})
        results, skipped = analyze_quiet(lp, ["me/old"], include_archived=True)
        self.assertEqual(skipped, [])
        self.assertTrue(results[0]["archived"])
        self.assertIn("(archived)", results[0]["label"])

    def test_not_found_is_skipped(self):
        lp = make_lp({})  # getByReference returns None for any reference
        results, skipped = analyze_quiet(lp, ["me/ghost"])
        self.assertEqual(results, [])
        self.assertEqual(skipped, [("me/ghost", "not found or no access")])

    def test_private_label_and_borderline(self):
        lp = make_lp({"me/p": FakeArchive(
            private=True,
            names=["nvidia-graphics-drivers-580", "foo-modules", "bar"])})
        results, _ = analyze_quiet(lp, ["me/p"])
        r = results[0]
        self.assertTrue(r["private"])
        self.assertIn("(private)", r["label"])
        self.assertEqual(r["borderline"],
                         ["foo-modules", "nvidia-graphics-drivers-580"])


class GlobalUniqueTests(unittest.TestCase):
    def test_dedup_across_ppas(self):
        lp = make_lp({
            "a/one": FakeArchive(names=["shared", "a-only", "linux-x"]),
            "b/two": FakeArchive(names=["shared", "b-only"]),
        })
        results, _ = analyze_quiet(lp, ["a/one", "b/two"])
        _, tot_nk, tot_k = pps.build_table(results)
        self.assertEqual((tot_nk, tot_k), (4, 1))          # additive
        self.assertEqual(pps.global_unique_counts(results), (3, 1))  # distinct


class BuildTableTests(unittest.TestCase):
    def test_totals_and_rectangular_shape(self):
        lp = make_lp({"me/ppa": FakeArchive(names=["a", "b", "linux-z"])})
        results, _ = analyze_quiet(lp, ["me/ppa"])
        table, tot_nk, tot_k = pps.build_table(results)
        self.assertEqual((tot_nk, tot_k), (2, 1))
        self.assertIn("Non-kernel", table)
        self.assertIn("Kernel", table)
        self.assertNotIn("Kernel package names", table)
        self.assertIn("TOTAL", table)
        lines = table.splitlines()
        self.assertTrue(all(len(ln) == len(lines[0]) for ln in lines))


class ExitCodeTests(unittest.TestCase):
    def test_clean_run_is_ok(self):
        self.assertEqual(pps._exit_code([]), pps.EXIT_OK)

    def test_archived_only_is_ok(self):
        self.assertEqual(pps._exit_code([("me/old", "archived")]), pps.EXIT_OK)

    def test_other_skip_is_partial(self):
        self.assertEqual(
            pps._exit_code([("me/x", "not found or no access")]), pps.EXIT_PARTIAL)


class BuildJsonTests(unittest.TestCase):
    def test_structure_and_serializable(self):
        lp = make_lp({
            "a/one": FakeArchive(names=["shared", "a-only", "linux-x"]),
            "b/two": FakeArchive(names=["shared", "b-only"]),
        })
        results, skipped = analyze_quiet(lp, ["a/one", "b/two"])
        args = pps.parse_args(["tester"])
        doc = pps.build_json(results, skipped, args)
        self.assertEqual(doc["auth_mode"], "authenticated")
        self.assertEqual(doc["lp_user"], "tester")
        self.assertEqual(len(doc["ppas"]), 2)
        self.assertEqual(doc["totals"]["non_kernel_additive"], 4)
        self.assertEqual(doc["totals"]["non_kernel_distinct_across_ppas"], 3)
        # round-trips cleanly through the json module
        self.assertEqual(
            json.loads(json.dumps(doc))["totals"]["kernel_additive"], 1)


class BuildTxtTests(unittest.TestCase):
    def test_sections_present(self):
        lp = make_lp({"me/ppa": FakeArchive(names=["a", "b", "linux-z"])})
        results, skipped = analyze_quiet(lp, ["me/ppa"])
        args = pps.parse_args(["tester"])
        table, _, _ = pps.build_table(results)
        txt = pps.build_txt(results, skipped, table, args)
        for marker in ("SUMMARY TABLE", "FULL PACKAGE LISTS", "NOTES",
                       "Distinct across ALL PPAs",
                       "Non-kernel packages:", "Kernel-related packages:"):
            self.assertIn(marker, txt)
        self.assertIn("a", txt)
        self.assertIn("b", txt)
        self.assertIn("linux-z", txt)
        self.assertTrue(txt.endswith("\n"))

    def test_lts_fallback_annotation(self):
        lp = make_lp({"me/ppa": FakeArchive(names=["a", "b"])})
        results, skipped = analyze_quiet(lp, ["me/ppa"])
        args = pps.parse_args(["tester", "--lts-series=resolute"])
        ubuntu_info = {
            "a": {"available": True, "version": "1.0-1", "matched_series": "tenacious"},
            "b": {"available": True, "version": "0.5-1", "matched_series": "resolute"},
        }
        table, _, _ = pps.build_table(results)
        txt = pps.build_txt(results, skipped, table, args, ubuntu_info=ubuntu_info)
        self.assertIn("LTS fallback: resolute", txt)
        self.assertIn("a  (PPA: 1.0-1 | tenacious: 1.0-1", txt)
        self.assertIn("b  (PPA: 1.0-1 | resolute [LTS fallback]: 0.5-1", txt)
        self.assertIn("of which matched only via the resolute LTS fallback", txt)


class WriteCsvTests(unittest.TestCase):
    def test_write_details_csv(self):
        import tempfile
        lp = make_lp({"me/ppa": FakeArchive(names=["a", "b", "linux-z"])})
        results, _ = analyze_quiet(lp, ["me/ppa"])
        ubuntu_info = {"a": {"available": True, "version": "2.0", "date_published": "2026-01-01 10:00:00"}, "b": {"available": False}}
        with tempfile.NamedTemporaryFile(mode="w+", delete=False, suffix=".csv") as tmp:
            pps.write_details_csv(tmp.name, results, ubuntu_info=ubuntu_info)
            tmp.seek(0)
            with open(tmp.name, "r", encoding="utf-8") as fh:
                content = fh.read()
        self.assertIn("Package,Type,Version in PPA,Date/Time arrived in PPA,Version in Ubuntu stonking,Date/Time arrived in Ubuntu stonking,Comparison (PPA vs Archive)", content)
        self.assertIn("me/ppa,a,non-kernel,1.0-1,none,2.0,2026-01-01 10:00:00,PPA older", content)
        self.assertIn("me/ppa,b,non-kernel,1.0-1,none,none,none,PPA only", content)
        self.assertIn("me/ppa,linux-z,kernel,1.0-1,none,N/A,N/A,N/A", content)

    def test_matched_ubuntu_series_column(self):
        import tempfile
        lp = make_lp({"me/ppa": FakeArchive(names=["a", "b"])})
        results, _ = analyze_quiet(lp, ["me/ppa"])
        ubuntu_info = {
            "a": {"available": True, "version": "2.0", "date_published": "2026-01-01 10:00:00",
                  "matched_series": "tenacious"},
            "b": {"available": True, "version": "0.5", "date_published": "2025-01-01 10:00:00",
                  "matched_series": "resolute"},
        }
        with tempfile.NamedTemporaryFile(mode="w+", delete=False, suffix=".csv") as tmp:
            pps.write_details_csv(tmp.name, results, ubuntu_info=ubuntu_info, series="tenacious")
            tmp.seek(0)
            with open(tmp.name, "r", encoding="utf-8") as fh:
                content = fh.read()
        self.assertIn("Matched Ubuntu Series", content)
        self.assertIn("me/ppa,a,non-kernel,1.0-1,none,2.0,2026-01-01 10:00:00,PPA older,tenacious", content)
        self.assertIn("me/ppa,b,non-kernel,1.0-1,none,0.5,2025-01-01 10:00:00,PPA newer,resolute", content)


class OutputFilenamesTests(unittest.TestCase):
    def test_timestamp_formatting(self):
        from datetime import datetime
        dt = datetime(2026, 8, 10, 14, 23, 45)
        csv_details_fn, meta_fn, archive_fn, txt_fn = pps.get_output_filenames(now=dt)
        self.assertEqual(csv_details_fn, "pe-ppa-package-details_20260810_14:23:45.csv")
        self.assertEqual(meta_fn, "pe-ppa-package-meta_20260810_14:23:45.json")
        self.assertEqual(archive_fn, "pe-ppa-package-archive_20260810_14:23:45.json")
        self.assertEqual(txt_fn, "pe-ppa-package-counts_20260810_14:23:45.txt")


class CheckUbuntuAvailabilityTests(unittest.TestCase):
    def test_empty_packages(self):
        res = pps.check_ubuntu_availability([], series="stonking")
        self.assertEqual(res, {})

    def test_fallback_chain(self):
        from unittest.mock import patch
        with patch.object(pps, "_check_ubuntu_via_launchpadlib", side_effect=RuntimeError("lplib fail")):
            with patch.object(pps, "_check_ubuntu_via_rmadison_cli", return_value={"pkg": {"available": True, "version": "1.0", "component": "main"}}) as mock_cli:
                with redirect_stderr(io.StringIO()):
                    res = pps.check_ubuntu_availability(["pkg"], series="stonking")
                self.assertTrue(res["pkg"]["available"])
                mock_cli.assert_called_once()

    def test_fallback_to_web_madison(self):
        from unittest.mock import patch
        with patch.object(pps, "_check_ubuntu_via_launchpadlib", side_effect=RuntimeError("lplib fail")):
            with patch.object(pps, "_check_ubuntu_via_rmadison_cli", side_effect=RuntimeError("cli fail")):
                with patch.object(pps, "_check_ubuntu_via_web_madison", return_value={"pkg": {"available": True, "version": "2.0", "component": "main"}}) as mock_web:
                    with redirect_stderr(io.StringIO()):
                        res = pps.check_ubuntu_availability(["pkg"], series="stonking")
                    self.assertTrue(res["pkg"]["available"])
                    mock_web.assert_called_once()

    def test_lts_fallback_via_launchpadlib(self):
        # The primary tier already fetches every series per package; a package
        # missing from the devel series but present in the LTS series should
        # be reported available, with matched_series recording the LTS hit.
        from unittest.mock import patch
        series_map_a = {"stonking": {"version": "1.0", "date": "2026-01-01 00:00:00"}}
        series_map_b = {"resolute": {"version": "0.9", "date": "2025-06-01 00:00:00"}}
        primary = (
            {"a": {"available": True, "version": "1.0", "date_published": "2026-01-01 00:00:00",
                   "component": "main", "matched_series": "stonking"},
             "b": {"available": True, "version": "0.9", "date_published": "2025-06-01 00:00:00",
                   "component": "main", "matched_series": "resolute"}},
            [],
            {"a": series_map_a, "b": series_map_b},
        )
        with patch.object(pps, "_check_ubuntu_via_launchpadlib", return_value=primary) as mock_lp:
            with redirect_stderr(io.StringIO()):
                res = pps.check_ubuntu_availability(["a", "b"], series="stonking", lts_series="resolute")
            mock_lp.assert_called_once_with(["a", "b"], "stonking", lts_series="resolute", lp=None)
            self.assertEqual(res["a"]["matched_series"], "stonking")
            self.assertEqual(res["b"]["matched_series"], "resolute")

    def test_lts_top_up_on_rmadison_fallback(self):
        # When the primary tier fails entirely, a still-unavailable package is
        # re-checked against the LTS series via the same fallback tool.
        from unittest.mock import patch

        def fake_rmadison(packages, series):
            if series == "stonking":
                return {p: {"available": False, "version": None, "date_published": None,
                            "component": None, "matched_series": None} for p in packages}
            return {p: {"available": True, "version": "0.5", "date_published": None,
                       "component": "main", "matched_series": series} for p in packages}

        with patch.object(pps, "_check_ubuntu_via_launchpadlib", side_effect=RuntimeError("lplib fail")):
            with patch.object(pps, "_check_ubuntu_via_rmadison_cli", side_effect=fake_rmadison):
                with redirect_stderr(io.StringIO()):
                    res = pps.check_ubuntu_availability(
                        ["pkg"], series="stonking", lts_series="resolute")
                self.assertTrue(res["pkg"]["available"])
                self.assertEqual(res["pkg"]["matched_series"], "resolute")

    def test_version_comparison_logic(self):
        self.assertEqual(pps.version_rel_str("1.0", "2.0"), "PPA older")
        self.assertEqual(pps.version_rel_str("2.0", "2.0"), "PPA same")
        self.assertEqual(pps.version_rel_str("2.0", "1.0"), "PPA newer")
        self.assertEqual(pps.version_rel_str("1.0", "none"), "PPA only")

    def test_version_comparison_ignores_ppa_suffix(self):
        # A PPA rebuild with no real content change compares as "PPA same",
        # not "PPA newer", regardless of the suffix style.
        self.assertEqual(pps.version_rel_str("1.2.3-1~rtxspark2", "1.2.3-1"), "PPA same")
        self.assertEqual(pps.version_rel_str("1.2.3-1~ppa3", "1.2.3-1"), "PPA same")
        self.assertEqual(pps.version_rel_str("1.2.3-1-ppa3", "1.2.3-1"), "PPA same")
        self.assertEqual(pps.version_rel_str("1.2.3-1~rtxspark2~jammy1", "1.2.3-1"), "PPA same")
        # Genuinely different content is still detected once the suffix is ignored.
        self.assertEqual(pps.version_rel_str("1.0-1~rtxspark1", "1.0-2"), "PPA older")
        self.assertEqual(pps.version_rel_str("1.0-3~rtxspark1", "1.0-2"), "PPA newer")
        # "ubuntuN"/"~rc1" etc. are real version content, not a PPA marker.
        self.assertEqual(pps.version_rel_str("1.0-1ubuntu5", "1.0-1"), "PPA newer")
        self.assertEqual(pps.version_rel_str("2.0~rc1-1", "2.0~rc1-1"), "PPA same")

    def test_with_ubuntu_info_in_reports(self):
        lp = make_lp({"me/ppa": FakeArchive(names=["a", "b", "linux-z"])})
        results, skipped = analyze_quiet(lp, ["me/ppa"])
        args = pps.parse_args(["tester", "--ubuntu-series=stonking", "--no-lts-fallback"])
        ubuntu_info = {
            "a": {"available": True, "version": "1.0-1", "component": "main"},
            "b": {"available": False, "version": None, "component": None},
        }
        table, _, _ = pps.build_table(results)
        txt = pps.build_txt(results, skipped, table, args, ubuntu_info=ubuntu_info)
        self.assertIn("UBUNTU ARCHIVE AVAILABILITY (series: stonking)", txt)
        self.assertIn("a  (PPA: 1.0-1 | stonking: 1.0-1 [PPA same])", txt)
        self.assertIn("b  (PPA: 1.0-1 | stonking: none [PPA only])", txt)


class PhaseFlagsAndReportTests(unittest.TestCase):
    def test_cli_phase_flags(self):
        a_default = pps.parse_args(["tester"])
        self.assertTrue(a_default.all)

        a_scan = pps.parse_args(["tester", "--scan"])
        self.assertTrue(a_scan.scan)
        self.assertFalse(a_scan.report)

        a_report = pps.parse_args(["--report"])
        self.assertTrue(a_report.report)
        self.assertFalse(a_report.scan)

        a_all = pps.parse_args(["tester", "-a"])
        self.assertTrue(a_all.all)

        a_test = pps.parse_args(["-t"])
        self.assertTrue(a_test.test)

        a_test_long = pps.parse_args(["--test", "--scan"])
        self.assertTrue(a_test_long.test)
        self.assertTrue(a_test_long.scan)

    def test_lastyear_flag(self):
        a_ly = pps.parse_args(["--lastyear"])
        self.assertTrue(a_ly.lastyear)
        self.assertEqual(a_ly.report, "lastyear")

    def test_load_local_scan_results(self):
        import os
        import tempfile
        lp = make_lp({"me/ppa": FakeArchive(names=["a", "b", "linux-z"])})
        results, _ = analyze_quiet(lp, ["me/ppa"])
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "pe-ppa-package-details_20260810_120000.csv")
            pps.write_details_csv(csv_path, results)
            loaded, _, path = pps.load_local_scan_results(tmpdir)
            self.assertEqual(path, csv_path)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["nonkernel"], ["a", "b"])
            self.assertEqual(loaded[0]["kernel"], ["linux-z"])

    def test_run_report_phase_in_memory(self):
        from contextlib import redirect_stdout
        lp = make_lp({"me/ppa": FakeArchive(names=["a", "b", "linux-z"])})
        results, _ = analyze_quiet(lp, ["me/ppa"])
        args = pps.parse_args(["tester", "--report"])
        ubuntu_info = {"a": {"available": True, "version": "1.0"}, "b": {"available": False}}
        with io.StringIO() as buf, redirect_stderr(io.StringIO()):
            with redirect_stdout(buf):
                pps.run_report_phase(args, results=results, ubuntu_info=ubuntu_info)
            out = buf.getvalue()
        self.assertIn("REPORTING PHASE", out)
        self.assertIn("Execution date:", out)
        self.assertIn("Reporting date:", out)
        self.assertIn("Distinct Non-Kernel Packages:", out)

    def test_get_current_devel_series(self):
        series = pps.get_current_devel_series()
        self.assertTrue(isinstance(series, str))
        self.assertTrue(len(series) > 0)

    def test_parse_target_date(self):
        dt1 = pps.parse_target_date("20260101")
        self.assertEqual(dt1.year, 2026)
        self.assertEqual(dt1.month, 1)
        self.assertEqual(dt1.day, 1)

    def test_run_report_phase_historical(self):
        from contextlib import redirect_stdout
        lp = make_lp({"me/ppa": FakeArchive(names=["a", "b", "linux-z"])})
        results, _ = analyze_quiet(lp, ["me/ppa"])
        args = pps.parse_args(["tester", "-r=20260101"])
        ubuntu_info = {"a": {"available": True, "version": "1.0", "date_published": "2026-06-01 12:00:00"}}
        with io.StringIO() as buf, redirect_stderr(io.StringIO()):
            with redirect_stdout(buf):
                pps.run_report_phase(args, results=results, ubuntu_info=ubuntu_info)
            out = buf.getvalue()
        self.assertIn("Execution date:", out)
        self.assertIn("Reporting date: 2026-01-01", out)

    def test_quarterly_deduplication(self):
        import csv
        import os
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "pe-ppa-package-details_20260810_120000.csv")
            with open(csv_path, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["PPA", "Package", "Type", "Version in PPA", "Date/Time arrived in PPA", "Version in Ubuntu stonking", "Date/Time arrived in Ubuntu stonking", "Comparison (PPA vs Archive)"])
                w.writerow(["ppa1", "pkg-a", "non-kernel", "1.0", "2025-01-01 10:00:00", "2.0", "2025-02-01 10:00:00", "PPA older"])
                w.writerow(["ppa2", "pkg-a", "non-kernel", "1.0", "2025-01-01 10:00:00", "2.0", "2025-02-01 10:00:00", "PPA older"])
                w.writerow(["ppa1", "pkg-b", "non-kernel", "1.0", "2025-01-01 10:00:00", "none", "none", "PPA only"])

            with io.StringIO() as buf, redirect_stderr(io.StringIO()):
                with redirect_stdout(buf):
                    pps.build_last_quarters_report(csv_path, outdir=tmpdir, write_files=False)
                out = buf.getvalue()
            self.assertIn("TREND SUMMARY", out)

    def test_missing_ubuntu_dates_detection_and_warning(self):
        import csv
        import os
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmpdir:
            # CSV with NO Ubuntu arrival dates (fallback-scan style).
            no_dates = os.path.join(tmpdir, "pe-ppa-package-details_20260101_000000.csv")
            with open(no_dates, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["PPA", "Package", "Type", "Version in PPA", "Date/Time arrived in PPA", "Version in Ubuntu stonking", "Date/Time arrived in Ubuntu stonking", "Comparison (PPA vs Archive)"])
                w.writerow(["ppa1", "pkg-a", "non-kernel", "1.0", "2025-01-01 10:00:00", "2.0", "none", "PPA older"])
            self.assertFalse(pps._has_ubuntu_dates_in_csv(no_dates))

            # CSV WITH an Ubuntu arrival date.
            with_dates = os.path.join(tmpdir, "pe-ppa-package-details_20260102_000000.csv")
            with open(with_dates, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["PPA", "Package", "Type", "Version in PPA", "Date/Time arrived in PPA", "Version in Ubuntu stonking", "Date/Time arrived in Ubuntu stonking", "Comparison (PPA vs Archive)"])
                w.writerow(["ppa1", "pkg-a", "non-kernel", "1.0", "2025-01-01 10:00:00", "2.0", "2025-02-01 10:00:00", "PPA older"])
            self.assertTrue(pps._has_ubuntu_dates_in_csv(with_dates))

            # A --lastyear report over the date-less CSV must emit the warning.
            err = io.StringIO()
            with redirect_stderr(err):
                with io.StringIO() as buf, redirect_stdout(buf):
                    pps.build_last_quarters_report(no_dates, outdir=tmpdir, write_files=False)
            self.assertIn("no 'arrived in Ubuntu' dates", err.getvalue())

    def test_has_ubuntu_dates_in_info(self):
        self.assertFalse(pps._has_ubuntu_dates_in_info({}))
        self.assertFalse(pps._has_ubuntu_dates_in_info(
            {"a": {"available": True, "date_published": None}}))
        self.assertTrue(pps._has_ubuntu_dates_in_info(
            {"a": {"available": True, "date_published": "2026-01-01 10:00:00"}}))

    def test_last_n_quarters_flag(self):
        a = pps.parse_args(["--last-n-quarters", "8"])
        self.assertTrue(a.lastyear)
        self.assertEqual(a.quarters_n, 8)
        a2 = pps.parse_args(["--lastyear"])
        self.assertEqual(a2.quarters_n, 4)

    def test_get_last_n_quarters(self):
        from datetime import datetime
        qs = pps.get_last_n_quarters(4, now_dt=datetime(2026, 8, 17))
        self.assertEqual([q["label"] for q in qs],
                         ["2025Q3", "2025Q4", "2026Q1", "2026Q2"])
        self.assertEqual(len(pps.get_last_n_quarters(6, now_dt=datetime(2026, 8, 17))), 6)
        self.assertFalse(any(q["partial"] for q in qs))

    def test_include_current_quarter_flag(self):
        a = pps.parse_args(["--include-current-quarter"])
        self.assertTrue(a.lastyear)
        self.assertTrue(a.include_current_quarter)
        a2 = pps.parse_args(["-icq", "--last-n-quarters", "2"])
        self.assertTrue(a2.lastyear)
        self.assertTrue(a2.include_current_quarter)
        self.assertEqual(a2.quarters_n, 2)
        a3 = pps.parse_args(["--lastyear"])
        self.assertFalse(a3.include_current_quarter)

    def test_get_current_quarter_partial(self):
        from datetime import datetime
        q = pps.get_current_quarter_partial(now_dt=datetime(2026, 12, 3))
        self.assertEqual(q["label"], "[2026Q4]")
        self.assertTrue(q["partial"])
        self.assertEqual(q["start_dt"], datetime(2026, 10, 1))
        self.assertEqual(q["end_dt"], datetime(2026, 12, 3))

    def test_quarterly_report_with_current_quarter(self):
        import csv
        import os
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "pe-ppa-package-details_20260810_120000.csv")
            with open(csv_path, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["PPA", "Package", "Type", "Version in PPA", "Date/Time arrived in PPA", "Version in Ubuntu stonking", "Date/Time arrived in Ubuntu stonking", "Comparison (PPA vs Archive)"])
                w.writerow(["ppa1", "pkg-a", "non-kernel", "1.0", "2025-01-01 10:00:00", "2.0", "2025-02-01 10:00:00", "PPA older"])

            with io.StringIO() as buf, redirect_stderr(io.StringIO()):
                with redirect_stdout(buf):
                    pps.build_last_quarters_report(
                        csv_path, outdir=tmpdir, write_files=False,
                        include_current_quarter=True)
                out = buf.getvalue()
            self.assertIn("Current Quarter (in progress)", out)
            self.assertIn("is the current, ongoing quarter (not yet complete)", out)
            self.assertRegex(out, r"\[\d{4}Q[1-4]\]")

            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                out_json = pps.build_last_quarters_report(
                    csv_path, outdir=tmpdir, write_files=False,
                    include_current_quarter=True, as_json=True)
            doc = json.loads(out_json)
            self.assertTrue(doc["include_current_quarter"])
            self.assertTrue(doc["quarters"][-1]["partial"])
            self.assertIsNotNone(doc["quarters"][-1]["period_start"])
            self.assertFalse(doc["quarters"][0]["partial"])

    def test_ubuntu_date_coverage(self):
        all_nk = ["a", "b", "c"]
        info = {
            "a": {"available": True, "date_published": "2026-01-01 10:00:00"},
            "b": {"available": True, "date_published": None},   # available, no date
            "c": {"available": False, "date_published": None},  # not in archive
        }
        cov = pps.ubuntu_date_coverage(all_nk, info)
        self.assertEqual(cov["distinct_non_kernel"], 3)
        self.assertEqual(cov["available_in_ubuntu"], 2)
        self.assertEqual(cov["with_arrival_date"], 1)
        self.assertEqual(cov["date_coverage_pct_of_available"], 50.0)

    def test_partial_fallback_merge_and_source(self):
        from unittest.mock import patch
        # Primary returns partial results with one failed package; fallback recovers it.
        primary = ({"a": {"available": True, "version": "1", "date_published": "2026-01-01 00:00:00", "component": "main"},
                    "b": {"available": False, "version": None, "date_published": None, "component": None}},
                   ["b"],
                   {"a": {"stonking": {"version": "1", "date": "2026-01-01 00:00:00"}}})
        with patch.object(pps, "_check_ubuntu_via_launchpadlib", return_value=primary):
            with patch.object(pps, "_check_ubuntu_via_rmadison_cli",
                              return_value={"b": {"available": True, "version": "2", "date_published": None, "component": "universe"}}):
                meta = {}
                with redirect_stderr(io.StringIO()):
                    res = pps.check_ubuntu_availability(["a", "b"], series="stonking", meta=meta)
                self.assertTrue(res["b"]["available"])       # recovered via fallback
                self.assertEqual(res["a"]["date_published"], "2026-01-01 00:00:00")
                self.assertEqual(meta["ubuntu_source"], "launchpad-api+partial-fallback")

    def test_scan_meta_structure(self):
        lp = make_lp({"me/ppa": FakeArchive(names=["a", "b", "linux-z"])})
        results, skipped = analyze_quiet(lp, ["me/ppa"])
        args = pps.parse_args(["tester"])
        ubuntu_info = {"a": {"available": True, "version": "2.0", "date_published": "2026-01-01 10:00:00"},
                       "b": {"available": False, "version": None, "date_published": None}}
        meta = pps.build_scan_meta(results, skipped, ubuntu_info, "stonking", "launchpad-api", args)
        self.assertEqual(meta["tool"], "pe-ppa-package-stats")
        self.assertEqual(meta["ubuntu_source"], "launchpad-api")
        self.assertEqual(meta["ubuntu_series"], "stonking")
        self.assertEqual(meta["ubuntu_coverage"]["with_arrival_date"], 1)

    def test_report_json_output(self):
        import csv
        import os
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "pe-ppa-package-details_20260810_120000.csv")
            with open(csv_path, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["PPA", "Package", "Type", "Version in PPA", "Date/Time arrived in PPA", "Version in Ubuntu stonking", "Date/Time arrived in Ubuntu stonking", "Comparison (PPA vs Archive)"])
                w.writerow(["ppa1", "pkg-a", "non-kernel", "1.0", "2025-01-01 10:00:00", "2.0", "2025-02-01 10:00:00", "PPA older"])
                w.writerow(["ppa1", "linux-x", "kernel", "1.0", "2025-01-01 10:00:00", "N/A", "N/A", "N/A"])
            # today JSON via CSV path
            with io.StringIO() as buf, redirect_stderr(io.StringIO()):
                with redirect_stdout(buf):
                    pps._report_from_csv(csv_path, series="stonking", target_date_str="today", as_json=True)
                doc = json.loads(buf.getvalue())
            self.assertEqual(doc["mode"], "today")
            self.assertEqual(doc["totals"]["ppa_older"], 1)
            self.assertIn("ubuntu_coverage", doc)
            self.assertEqual(len(doc["per_ppa"]), 1)

    def test_lastyear_json_output(self):
        import csv
        import os
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "pe-ppa-package-details_20260810_120000.csv")
            with open(csv_path, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["PPA", "Package", "Type", "Version in PPA", "Date/Time arrived in PPA", "Version in Ubuntu stonking", "Date/Time arrived in Ubuntu stonking", "Comparison (PPA vs Archive)"])
                w.writerow(["ppa1", "pkg-a", "non-kernel", "1.0", "2025-01-01 10:00:00", "2.0", "2025-02-01 10:00:00", "PPA older"])
            with io.StringIO() as buf, redirect_stderr(io.StringIO()):
                with redirect_stdout(buf):
                    pps.build_last_quarters_report(csv_path, n=4, outdir=tmpdir, write_files=False, as_json=True)
                doc = json.loads(buf.getvalue())
            self.assertEqual(doc["mode"], "last_quarters")
            self.assertEqual(doc["quarters_count"], 4)
            self.assertIn("ubuntu_coverage", doc)


class ReportCsvTests(unittest.TestCase):
    """pe-ppa-package-report_*.csv: overall metrics + per-PPA breakdown."""

    def _write_details(self, tmpdir, name="pe-ppa-package-details_20260810_120000.csv"):
        import csv
        import os
        path = os.path.join(tmpdir, name)
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["PPA", "Package", "Type", "Version in PPA", "Date/Time arrived in PPA",
                        "Version in Ubuntu tenacious", "Date/Time arrived in Ubuntu tenacious",
                        "Comparison (PPA vs Archive)", "Matched Ubuntu Series"])
            w.writerow(["ppa1", "pkg-a", "non-kernel", "2.0", "2025-01-01 10:00:00",
                        "1.0", "2025-02-01 10:00:00", "PPA newer", "tenacious"])
            w.writerow(["ppa1", "pkg-b", "non-kernel", "1.0", "2025-01-01 10:00:00",
                        "none", "none", "PPA only", "none"])
            w.writerow(["ppa1", "linux-x", "kernel", "1.0", "2025-01-01 10:00:00",
                        "N/A", "N/A", "N/A", "N/A"])
        return path

    def _run_report(self, tmpdir, extra=()):
        from contextlib import redirect_stdout
        args = pps.parse_args(["--report", "--outdir", tmpdir, *extra])
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            pps.run_report_phase(args)
        return err.getvalue()

    def test_rows_match_the_text_report(self):
        stats = {"analyzed_ppas": 2, "tot_nk": 20, "tot_k": 3, "g_nk": 16, "g_k": 2,
                 "older": 4, "same": 8, "newer": 1, "only": 3,
                 "lts_series": "resolute", "lts_matched": 2}
        per_ppa = [{"ppa": "me/p", "non_kernel": 8, "kernel": 1, "ppa_older": 2,
                    "ppa_same": 4, "ppa_newer": 0, "ppa_only": 2}]
        header, rows = pps._overall_csv_rows("tenacious", stats, True)
        self.assertEqual(header, ["Metric", "Count", "Percentage"])
        by_metric = {r[0]: r for r in rows}
        self.assertEqual(by_metric["PPA same as archive (tenacious)"], ("PPA same as archive (tenacious)", 8, 50.0))
        self.assertEqual(by_metric["... of which via resolute LTS fallback"][1:], (2, 12.5))
        self.assertEqual(by_metric["Analyzed PPAs"][1:], (2, ""))
        header, rows = pps._per_ppa_csv_rows(per_ppa)
        self.assertEqual(len(header), 11)
        self.assertEqual(rows[0][0], "me/p")
        self.assertEqual(rows[0][3:7], [2, 4, 0, 2])
        self.assertEqual(rows[0][7:], [25.0, 50.0, 0.0, 25.0])

    def test_without_ubuntu_check_only_the_neutral_counts(self):
        _header, rows = pps._overall_csv_rows("tenacious", {"tot_nk": 3, "tot_k": 1, "g_nk": 3,
                                                           "g_k": 1, "analyzed_ppas": 1}, False)
        self.assertEqual(len(rows), 5)
        self.assertFalse(any(r[0].startswith("PPA ") for r in rows))

    def test_report_phase_writes_the_csv_honoring_outdir_and_no_files(self):
        import csv
        import glob
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            self._write_details(tmpdir)
            self._run_report(tmpdir, extra=["--no-files"])
            self.assertEqual(glob.glob(os.path.join(tmpdir, "pe-ppa-package-report_*.csv")), [])

            log = self._run_report(tmpdir)
            self.assertIn("Wrote report CSV", log)
            files = glob.glob(os.path.join(tmpdir, "pe-ppa-package-report_*.csv"))
            self.assertEqual(len(files), 1)
            with open(files[0], encoding="utf-8") as fh:
                rows = list(csv.reader(fh))
        self.assertEqual(rows[0], ["Tool", f"{pps.APP_NAME} {pps.TOOL_VERSION}"])
        self.assertIn(["Mode", "today"], rows)
        overall = {r[0]: r for r in rows if len(r) == 3 and r[0].startswith("PPA ")}
        self.assertEqual(overall["PPA newer than archive (tenacious)"][1], "1")
        self.assertEqual(overall["PPA only (NOT in archive tenacious)"][1], "1")
        per_hdr = rows.index(["PPA", "Non-Kernel", "Kernel", "PPA older", "PPA same", "PPA newer",
                              "PPA only", "PPA older %", "PPA same %", "PPA newer %", "PPA only %"])
        self.assertEqual(rows[per_hdr + 1][:7], ["ppa1", "2", "1", "0", "0", "1", "1"])

    def test_quarterly_csv_has_one_row_per_quarter(self):
        import csv
        import os
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = self._write_details(tmpdir)
            err = io.StringIO()
            with redirect_stderr(err), redirect_stdout(io.StringIO()):
                pps.build_last_quarters_report(csv_path, n=2, outdir=tmpdir, write_files=True)
            self.assertIn("Wrote quarterly CSV report", err.getvalue())
            path = os.path.join(tmpdir, pps.QUARTERS_CSV_NAME)
            with open(path, encoding="utf-8") as fh:
                rows = list(csv.reader(fh))
        header = next(r for r in rows if r and r[0] == "Quarter")
        self.assertIn("Partial", header)
        quarters = [r for r in rows if r and r[0].startswith("20") and "Q" in r[0]]
        self.assertEqual(len(quarters), 2)
        self.assertEqual([q[header.index("Partial")] for q in quarters], ["no", "no"])

    def test_library_use_without_cli_args_writes_nothing(self):
        self.assertIsNone(pps._maybe_write_report_csv("tenacious", {"per_ppa": []}, True, pps.UbuntuData()))


class ArchiveSidecarTests(unittest.TestCase):
    ARCHIVE = {
        "pkg-a": {
            "stonking": {"version": "2.0", "date": "2025-02-01 10:00:00"},
            "questing": {"version": "1.5", "date": "2025-01-15 10:00:00"},
        }
    }

    def _write_csv(self, path):
        import csv
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["PPA", "Package", "Type", "Version in PPA", "Date/Time arrived in PPA",
                        "Version in Ubuntu stonking", "Date/Time arrived in Ubuntu stonking",
                        "Comparison (PPA vs Archive)"])
            w.writerow(["ppa1", "pkg-a", "non-kernel", "1.0", "2025-01-01 10:00:00",
                        "2.0", "2025-02-01 10:00:00", "PPA older"])

    def test_write_and_load_archive_roundtrip(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            path = os.path.join(tmpdir, "pe-ppa-package-archive_20260810_120000.json")
            pps.write_archive_map(path, self.ARCHIVE, "stonking")
            packages, series_seen = pps.load_latest_archive_map(tmpdir)
            self.assertEqual(packages, self.ARCHIVE)
            self.assertEqual(set(series_seen), {"stonking", "questing"})
            self.assertEqual(pps.archive_ver_date(packages, "pkg-a", "questing"),
                             ("1.5", "2025-01-15 10:00:00"))

    def test_report_uses_archive_snapshot_for_covered_series(self):
        import os
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "pe-ppa-package-details_20260810_120000.csv")
            self._write_csv(csv_path)
            udata = pps.UbuntuData(archive=self.ARCHIVE,
                                   series_seen=["stonking", "questing"], scan_series="stonking")
            err = io.StringIO()
            with io.StringIO() as buf, redirect_stderr(err):
                with redirect_stdout(buf):
                    pps._report_from_csv(csv_path, series="questing",
                                         target_date_str="20250601", as_json=True, udata=udata)
                doc = json.loads(buf.getvalue())
            # questing is covered by the archive snapshot -> no mismatch note.
            self.assertNotIn("series", err.getvalue().lower().replace("ubuntu series", ""))
            self.assertEqual(doc["ubuntu_series"], "questing")
            self.assertEqual(doc["totals"]["ppa_older"], 1)

    def test_series_mismatch_note_when_uncovered(self):
        import os
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "pe-ppa-package-details_20260810_120000.csv")
            self._write_csv(csv_path)
            udata = pps.UbuntuData(archive={}, series_seen=[], scan_series="stonking")
            err = io.StringIO()
            with io.StringIO() as buf, redirect_stderr(err):
                with redirect_stdout(buf):
                    pps._report_from_csv(csv_path, series="questing",
                                         target_date_str="20250601", as_json=True, udata=udata)
                doc = json.loads(buf.getvalue())
            self.assertIn("differs from the scanned archive", err.getvalue())
            # Falls back to the scanned-series columns as an approximation.
            self.assertEqual(doc["totals"]["ppa_older"], 1)

    def test_quarterly_source_marks_archive_when_covered(self):
        import os
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "pe-ppa-package-details_20260810_120000.csv")
            self._write_csv(csv_path)
            # Cover every quarter's series so all rows are marked 'archive'.
            all_series = [s[0] for s in pps.UBUNTU_SERIES_TIMELINE]
            archive = {"pkg-a": {s: {"version": "2.0", "date": "2025-02-01 10:00:00"}
                                 for s in all_series}}
            pps.write_archive_map(
                os.path.join(tmpdir, "pe-ppa-package-archive_20260810_120000.json"),
                archive, "stonking")
            with io.StringIO() as buf, redirect_stderr(io.StringIO()):
                with redirect_stdout(buf):
                    pps.build_last_quarters_report(csv_path, n=4, outdir=tmpdir,
                                                   write_files=False, as_json=True)
                doc = json.loads(buf.getvalue())
            self.assertTrue(all(q["series_source"] == "archive" for q in doc["quarters"]))


class MainBannerTests(unittest.TestCase):
    def test_prints_scriptname_and_version_first(self):
        import os
        from contextlib import redirect_stdout
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit):
                pps.main(["--help"])
        expected = f"{os.path.basename(pps.__file__)} v{pps.TOOL_VERSION}\n"
        self.assertTrue(err.getvalue().startswith(expected))


if __name__ == "__main__":
    unittest.main()
