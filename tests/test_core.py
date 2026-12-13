#!/usr/bin/env python3
"""Unit tests for the vscan2026 core (extracted module).

Run via tests/run_tests.sh which extracts the embedded Python from
vscan2026.sh to tests/_core.py first.
"""
import datetime as _dt
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vscan_core as v  # noqa: E402


def rec(cid, products, score=9.8, sev="critical"):
    return {"id": cid, "desc": "test", "score": score, "severity": sev,
            "vector": "", "published": "2026-06-01", "refs": [],
            "products": products, "kev": False, "kev_due": None,
            "kev_action": None, "kev_added": None, "ransomware": None}


def prod(ptype, vendor, product, version="*", **kw):
    d = {"ptype": ptype, "vendor": vendor, "product": product,
         "version": version, "start_inc": None, "start_exc": None,
         "end_inc": None, "end_exc": None, "vulnerable": True}
    d.update(kw)
    return d


def item(name, version, src="dpkg", evidence="pkg"):
    return {"name": name, "version": version, "src": src, "evidence": evidence}


UBUNTU_INV = [item("Ubuntu", "24.04", "osrelease"),
              item("ubuntu", "24.04", "osrelease-id"),
              item("linux_kernel", "7.0.0-44-generic", "uname"),
              item("zammad", "6.4.2", "dpkg"),
              item("curl", "8.5.0", "dpkg"),
              item("python", "3.12.3", "cmdline"),
              item("docker", "27.0.1", "cmdline")]


class VersionMath(unittest.TestCase):
    def test_vcmp(self):
        self.assertEqual(v.vcmp("1.2.3", "1.2.3"), 0)
        self.assertEqual(v.vcmp("1.2.3", "1.2.10"), -1)
        self.assertEqual(v.vcmp("6.4.2", "6.3.0"), 1)
        self.assertEqual(v.vcmp("9.6p1", "9.6"), 1)
        self.assertEqual(v.vcmp("3.14", "3.9"), 1)

    def test_range(self):
        self.assertTrue(v.version_in_range("6.4.2", start_inc="6.3.0",
                                           end_exc="6.5.4"))
        self.assertFalse(v.version_in_range("6.5.4", start_inc="6.3.0",
                                            end_exc="6.5.4"))
        self.assertTrue(v.version_in_range("6.5.4", start_inc="6.3.0",
                                           end_inc="6.5.4"))

    def test_concrete_boundary(self):
        # boundary-aware prefix: 9.6 matches 9.6p1/9.6.1 but not 9.65
        self.assertTrue(v._concrete_match("9.6p1", "9.6"))
        self.assertTrue(v._concrete_match("9.6.1", "9.6"))
        self.assertFalse(v._concrete_match("9.65", "9.6"))
        self.assertTrue(v._concrete_match("9.6", "9.6"))


class MatchingRules(unittest.TestCase):
    """The Zammad-style false positive regression + gating rules."""

    def zammad_record(self):
        # Mirrors the real CVE-2026-102489 shape: bounded zammad entries
        # plus wildcard 'dependency context' CPEs for docker and kernel.
        return rec("CVE-2026-TEST-Z", [
            prod("a", "zammad", "zammad", "*", start_inc="6.3.0",
                 end_inc="6.5.4"),
            prod("a", "docker", "docker", "-"),
            prod("o", "linux", "linux_kernel", "-"),
        ])

    def test_wildcards_ignored_when_record_has_bounds(self):
        records = {"CVE-2026-TEST-Z": self.zammad_record()}
        fnd = v.match_findings(records, UBUNTU_INV, None, "t")
        by_cve = [f for f in fnd if f["cve"] == "CVE-2026-TEST-Z"]
        prods = {f["product"] for f in by_cve}
        self.assertNotIn("linux_kernel", prods,
                         "kernel must not match a wildcard entry when the "
                         "advisory pins other products")
        self.assertNotIn("docker", prods)
        self.assertIn("zammad", prods)
        z = [f for f in by_cve if f["product"] == "zammad"]
        self.assertEqual(z[0]["confidence"], v.CONF_CONFIRMED)
        self.assertEqual(z[0]["version"], "6.4.2")

    def test_out_of_range_zammad_not_flagged(self):
        records = {"CVE-2026-TEST-Z": self.zammad_record()}
        inv = [item("zammad", "7.1.3", "dpkg")] + \
            [i for i in UBUNTU_INV if i["name"] != "zammad"]
        fnd = v.match_findings(records, inv, None, "t")
        self.assertEqual([f for f in fnd
                          if f["cve"] == "CVE-2026-TEST-Z"], [])

    def test_wildcard_only_record_is_potential(self):
        records = {"CVE-2026-TEST-W": rec("CVE-2026-TEST-W", [
            prod("a", "n/a", "python", "-")], score=8.1, sev="high")}
        fnd = v.match_findings(records, UBUNTU_INV, None, "t")
        f = [x for x in fnd if x["cve"] == "CVE-2026-TEST-W"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["confidence"], v.CONF_POTENTIAL)
        self.assertIn("wildcard", f[0]["match_reason"])

    def test_kernel_requires_linux_vendor(self):
        records = {"CVE-2026-TEST-K": rec("CVE-2026-TEST-K", [
            prod("o", "notlinux", "linux_kernel", "*", start_inc="6.0",
                 end_exc="8.0")])}
        fnd = v.match_findings(records, UBUNTU_INV, None, "t")
        self.assertEqual([f for f in fnd if f["cve"] == "CVE-2026-TEST-K"],
                         [])

    def test_kernel_linux_vendor_matches(self):
        records = {"CVE-2026-TEST-K2": rec("CVE-2026-TEST-K2", [
            prod("o", "linux", "linux_kernel", "*", start_inc="7.0.0",
                 end_exc="7.0.45")])}
        fnd = v.match_findings(records, UBUNTU_INV, None, "t")
        f = [x for x in fnd if x["cve"] == "CVE-2026-TEST-K2"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["product"], "linux_kernel")

    def test_distro_vendor_gate(self):
        records = {"CVE-2026-TEST-D": rec("CVE-2026-TEST-D", [
            prod("a", "debian", "curl", "*", start_inc="8.0",
                 end_exc="8.6")], score=8.0, sev="high")}
        # Ubuntu host: Debian-packaged curl CPE must not apply
        fnd = v.match_findings(records, UBUNTU_INV, None, "t")
        self.assertEqual([f for f in fnd if f["cve"] == "CVE-2026-TEST-D"],
                         [])
        # Debian host: applies
        deb_inv = [item("Debian", "12", "osrelease"),
                   item("debian", "12", "osrelease-id"),
                   item("curl", "8.5.0", "dpkg")]
        fnd = v.match_findings(records, deb_inv, None, "t")
        f = [x for x in fnd if x["cve"] == "CVE-2026-TEST-D"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["confidence"], v.CONF_CONFIRMED)

    def test_unknown_distro_allows_but_flagged(self):
        records = {"CVE-2026-TEST-D2": rec("CVE-2026-TEST-D2", [
            prod("a", "alpine", "curl", "*", start_inc="8.0",
                 end_exc="8.6")], score=8.0, sev="high")}
        inv = [item("curl", "8.5.0", "dpkg")]  # no OS identity at all
        fnd = v.match_findings(records, inv, None, "t")
        f = [x for x in fnd if x["cve"] == "CVE-2026-TEST-D2"]
        self.assertEqual(len(f), 1)

    def test_no_version_item_skipped(self):
        records = {"CVE-2026-TEST-N": rec("CVE-2026-TEST-N", [
            prod("a", "acme", "curl", "*", start_inc="8.0", end_exc="8.6")])}
        inv = [item("curl", "", "dpkg")]
        fnd = v.match_findings(records, inv, None, "t")
        self.assertEqual(fnd, [])

    def test_os_cpe_pathway_filtered(self):
        # OS pathway: only >=7 or KEV, always POTENTIAL
        records = {
            "CVE-2026-TEST-O1": rec("CVE-2026-TEST-O1", [
                prod("o", "canonical", "ubuntu_linux", "*", start_inc="24.04",
                     end_exc="24.06")], score=9.0, sev="high"),
            "CVE-2026-TEST-O2": rec("CVE-2026-TEST-O2", [
                prod("o", "canonical", "ubuntu_linux", "*", start_inc="24.04",
                     end_exc="24.06")], score=5.0, sev="medium"),
        }
        fnd = v.match_findings(records, UBUNTU_INV, None, "t")
        ids = {f["cve"] for f in fnd}
        self.assertIn("CVE-2026-TEST-O1", ids)
        self.assertNotIn("CVE-2026-TEST-O2", ids)
        o1 = [f for f in fnd if f["cve"] == "CVE-2026-TEST-O1"][0]
        self.assertEqual(o1["confidence"], v.CONF_POTENTIAL)


class MitigationPlan(unittest.TestCase):
    def test_grouping_and_ranking(self):
        findings = [
            {"cve": "CVE-2026-A", "score": 10.0, "severity": "critical",
             "kev": True, "kev_due": "2026-12-01", "kev_action": "Patch",
             "product": "nginx", "version": "1.0", "host": "h",
             "confidence": v.CONF_CONFIRMED, "evidence": ["x"],
             "fix_target": "1.25.3", "match_reason": ""},
            {"cve": "CVE-2026-B", "score": 9.0, "severity": "critical",
             "kev": False, "product": "nginx", "version": "1.0", "host": "h",
             "confidence": v.CONF_VERIFIED, "evidence": ["x"],
             "fix_target": "1.25.3", "match_reason": ""},
            {"cve": "CVE-2026-C", "score": 5.0, "severity": "medium",
             "kev": False, "product": "zlib", "version": "1.2", "host": "h",
             "confidence": v.CONF_POTENTIAL, "evidence": ["x"],
             "fix_target": None, "match_reason": "wildcard CPE"},
        ]
        groups = v.mitigation_groups(findings)
        # A and B merge into one "upgrade nginx" group by design
        self.assertEqual(len(groups), 2)
        top = groups[0]
        self.assertEqual(top["kind"], "upgrade")
        self.assertEqual(top["key"], "nginx")
        self.assertEqual(top["count"], 2)
        self.assertEqual(top["p0"], 1)
        self.assertGreater(top["weight"], 10)
        self.assertIn("1.25.3", top["targets"])
        label = v.mitigation_label(top)
        self.assertIn("nginx", label)

    def test_mitigation_steps_kev(self):
        f = {"product": "zammad", "kev_action": "Update software",
             "kev_due": "2027-01-01", "fix_target": "6.5.5",
             "refs": ["https://example.com/x"], "match_reason": ""}
        steps = v.mitigation_steps(f)
        self.assertTrue(any("KEV required action" in s for s in steps))
        self.assertTrue(any("6.5.5" in s for s in steps))
        self.assertTrue(any("mitigate exposure" in s for s in steps))


class CacheMeta(unittest.TestCase):
    def test_freshness_line_empty(self):
        self.assertIn("EMPTY", v.cache_freshness_line(None))

    def test_freshness_stale(self):
        meta = {"fetched": (_dt.datetime.now() - _dt.timedelta(days=30)
                            ).isoformat(), "count": 5,
                "coverage_from": "2020-01-01", "coverage_to": "2020-12-31"}
        line = v.cache_freshness_line(meta)
        self.assertIn("STALE", line)
        meta["fetched"] = _dt.datetime.now().isoformat()
        self.assertNotIn("STALE", v.cache_freshness_line(meta))

    def test_cache_roundtrip(self):
        old = v.CVE_CACHE
        try:
            path = os.path.join(tempfile.mkdtemp(), "test_cve_cache.json")
            v.CVE_CACHE = path
            records = {"CVE-2026-X": rec("CVE-2026-X", [
                prod("a", "acme", "widget", "*", start_inc="1.0",
                     end_exc="2.0")])}
            meta = v._write_cve_cache(records, "full")
            self.assertEqual(meta["count"], 1)
            m2, r2 = v.load_cve_cache()
            self.assertEqual(m2["count"], 1)
            self.assertIn("CVE-2026-X", r2)
        finally:
            v.CVE_CACHE = old
            try:
                os.remove(path)
            except OSError:
                pass


class DistroAccurate(unittest.TestCase):
    """v2.2.0: CPE update-field folding, kernel base logic, USN resolution,
    detection checks."""

    def test_parse_cpe_update_folded(self):
        # linux_kernel 7.0:rc1 must fold to '7.0rc1' so it can NOT prefix-
        # match a released 7.0.0 (the CVE-2026-31431 FP mechanism)
        p = v.parse_cpe("cpe:2.3:o:linux:linux_kernel:7.0:rc1:*:*:*:*:*:*")
        self.assertEqual(p[3], "7.0rc1")
        p2 = v.parse_cpe("cpe:2.3:o:linux:linux_kernel:7.0.14:*:*:*:*:*:*")
        self.assertEqual(p2[3], "7.0.14")
        # '*' or '-' update stays clean
        p3 = v.parse_cpe("cpe:2.3:o:linux:linux_kernel:7.0:*:*:*:*:*:*")
        self.assertEqual(p3[3], "7.0")

    def test_kernel_base_version(self):
        self.assertEqual(v.kernel_base_version("7.0.0-44-generic"), "7.0.0")
        self.assertEqual(v.kernel_base_version("6.8.0-49-generic"), "6.8.0")
        self.assertEqual(v.kernel_base_version("7.0.14"), "7.0.14")

    def test_uname_to_pkgver(self):
        self.assertEqual(v._uname_to_pkgver("7.0.0-44-generic"), "7.0.0-44.44")

    def test_parse_usn_notice_is_source_only(self):
        # mirrors real USN shape: flavor sources + binaries; ONLY is_source
        # entries may feed the fix map (cloud-flavor binaries polluted the
        # generic linux bucket in v2.2.0-draft)
        notice = {
            "cves": [{"id": "CVE-2026-63857"}, {"id": "CVE-2026-63858"}],
            "release_packages": {"resolute": [
                {"name": "linux-nvidia-bos", "version": "7.0.0-2016.16",
                 "is_source": True},
                {"name": "linux-image-7.0.0-2016-nvidia-bos",
                 "version": "7.0.0-2016.16", "is_source": False},
                {"name": "linux", "version": "7.0.0-28.28",
                 "is_source": True},
            ]},
        }
        out = v.parse_usn_notice(notice, "resolute")
        # generic linux bucket holds ONLY the generic fix; flavor fixes are
        # separate keys and can never masquerade as the generic fix
        self.assertEqual(out["CVE-2026-63857"]["linux"], {"7.0.0-28.28"})
        self.assertEqual(out["CVE-2026-63857"]["linux-nvidia-bos"],
                         {"7.0.0-2016.16"})
        self.assertEqual(out["CVE-2026-63858"]["linux"], {"7.0.0-28.28"})

    def test_parse_usn_notice_other_release_ignored(self):
        notice = {"cves": [{"id": "CVE-2026-X"}],
                  "release_packages": {"noble": [
                      {"name": "curl", "version": "8.0", "is_source": True}]}}
        self.assertEqual(v.parse_usn_notice(notice, "resolute"), {})

    def test_kernel_flavor_source(self):
        self.assertEqual(v.kernel_flavor_source("7.0.0-44-generic"), "linux")
        self.assertEqual(v.kernel_flavor_source("6.8.0-1012-aws"),
                         "linux-aws")
        self.assertEqual(v.kernel_flavor_source("6.8.0-1015-azure"),
                         "linux-azure")
        self.assertEqual(v.kernel_flavor_source("7.0.0-1015-raspi"),
                         "linux-raspi")
        self.assertEqual(v.kernel_flavor_source("7.0.0-44"), "linux")

    def test_is_esm_version(self):
        self.assertTrue(v._is_esm_version("7:8.0.1-3ubuntu2+esm5"))
        self.assertTrue(v._is_esm_version("1.2-1~esm1"))
        self.assertFalse(v._is_esm_version("8.18.0-1ubuntu2.8"))

    def test_dpkg_version_for(self):
        inv = [item("curl", "8.18.0-1ubuntu2.8", "dpkg"),
               item("linux_kernel", "7.0.0-44.44", "dpkg"),
               item("nodejs", "24.15.0", "cmdline")]
        self.assertEqual(v._dpkg_version_for(inv, "curl"),
                         "8.18.0-1ubuntu2.8")
        self.assertEqual(v._dpkg_version_for(inv, "libcurl4t64"),
                         "8.18.0-1ubuntu2.8")
        self.assertIsNone(v._dpkg_version_for(inv, "nodejs"))
        self.assertEqual(v._dpkg_version_for(inv, "linux_kernel"),
                         "7.0.0-44.44")

    def _dtmp(self):
        import tempfile
        return tempfile.mkdtemp(prefix="vscan-dt-")

    def test_distro_resolution_patched_confirmed_no_usn(self):
        d = self._dtmp()
        cache = os.path.join(d, "distro_status.json")
        data = {"format": 2, "release": "resolute", "count": 2,
                "fetched": _dt.datetime.now().isoformat(),
                "fixed": {
                    "CVE-2026-KFIXED": {"linux": ["7.0.0-40.40"]},
                    "CVE-2026-KVULN": {"linux": ["9.9.9"]},
                }}
        with open(cache, "w") as fh:
            json.dump(data, fh)
        inv = [item("linux_kernel", "7.0.0-44-generic", "uname"),
               item("linux_kernel", "7.0.0-44.44", "dpkg")]
        inv_map = {"local": inv}
        mk = lambda cid, c: {  # noqa: E731
            "cve": cid, "product": "linux_kernel", "version":
            "7.0.0-44-generic", "host": "local", "confidence": c,
            "srcs": ["uname"], "evidence": []}
        old = v.DISTRO_CACHE
        try:
            v.DISTRO_CACHE = cache
            out, applied = v.resolve_distro_status(
                [mk("CVE-2026-KFIXED", v.CONF_CONFIRMED),
                 mk("CVE-2026-KVULN", v.CONF_POTENTIAL)], inv_map)
            self.assertTrue(applied)
            self.assertEqual(len(out), 1)          # patched one dropped
            self.assertEqual(out[0]["cve"], "CVE-2026-KVULN")
            self.assertEqual(out[0]["confidence"], v.CONF_CONFIRMED)
            self.assertEqual(out[0]["fix_target"], "9.9.9")
        finally:
            v.DISTRO_CACHE = old
            import shutil
            shutil.rmtree(d)

    def test_distro_no_cache_is_noop(self):
        old = v.DISTRO_CACHE
        try:
            v.DISTRO_CACHE = "/nonexistent/distro_status.json"
            f = {"cve": "CVE-2026-X", "product": "curl", "version": "8.5.0",
                 "host": "local", "confidence": v.CONF_CONFIRMED,
                 "srcs": ["dpkg"], "evidence": []}
            out, applied = v.resolve_distro_status([f], {"local": [f]})
            self.assertFalse(applied)
            self.assertEqual(len(out), 1)
        finally:
            v.DISTRO_CACHE = old

    def test_distro_cmdline_resolved_via_dpkg(self):
        d = self._dtmp()
        cache = os.path.join(d, "distro_status.json")
        with open(cache, "w") as fh:
            json.dump({"format": 2, "release": "resolute", "count": 1,
                       "fetched": _dt.datetime.now().isoformat(),
                       "fixed": {"CVE-2026-CURL": {"curl":
                                   ["8.18.0-1ubuntu2.9"]}}}, fh)
        inv = [item("curl", "8.18.0-1ubuntu2.8", "dpkg"),
               item("curl", "8.18.0", "cmdline")]
        f = {"cve": "CVE-2026-CURL", "product": "curl", "version": "8.18.0",
             "host": "local", "confidence": v.CONF_CONFIRMED,
             "srcs": ["cmdline"], "evidence": [], "fix_target": None}
        old = v.DISTRO_CACHE
        try:
            v.DISTRO_CACHE = cache
            out, _ = v.resolve_distro_status([f], {"local": inv})
            self.assertEqual(len(out), 1)
            self.assertEqual(out[0]["confidence"], v.CONF_CONFIRMED)
            self.assertEqual(out[0]["fix_target"], "8.18.0-1ubuntu2.9")
            self.assertTrue(out[0].get("distro_resolved"))
        finally:
            v.DISTRO_CACHE = old
            import shutil
            shutil.rmtree(d)

    def test_distro_esm_only_downgrades(self):
        d = self._dtmp()
        cache = os.path.join(d, "distro_status.json")
        with open(cache, "w") as fh:
            json.dump({"format": 2, "release": "resolute", "count": 1,
                       "fetched": _dt.datetime.now().isoformat(),
                       "fixed": {"CVE-2026-FFM": {"ffmpeg":
                                   ["7:8.0.1-3ubuntu2+esm5"]}}}, fh)
        inv = [item("ffmpeg", "7:8.0.1-3ubuntu2", "dpkg")]
        f = {"cve": "CVE-2026-FFM", "product": "ffmpeg",
             "version": "7:8.0.1-3ubuntu2", "host": "local",
             "confidence": v.CONF_CONFIRMED, "srcs": ["dpkg"],
             "evidence": []}
        old = v.DISTRO_CACHE
        try:
            v.DISTRO_CACHE = cache
            out, _ = v.resolve_distro_status([f], {"local": inv})
            self.assertEqual(len(out), 1)
            self.assertEqual(out[0]["confidence"], v.CONF_POTENTIAL)
            self.assertIn("ESM", " ".join(out[0]["evidence"]))
        finally:
            v.DISTRO_CACHE = old
            import shutil
            shutil.rmtree(d)

    def test_distro_pip_only_is_skipped(self):
        d = self._dtmp()
        cache = os.path.join(d, "distro_status.json")
        with open(cache, "w") as fh:
            json.dump({"format": 2, "release": "resolute", "count": 1,
                       "fetched": _dt.datetime.now().isoformat(),
                       "fixed": {"CVE-2026-PIL": {"pillow":
                                   ["12.1.1-2ubuntu1.5"]}}}, fh)
        f = {"cve": "CVE-2026-PIL", "product": "pillow", "version": "12.1.1",
             "host": "local", "confidence": v.CONF_CONFIRMED,
             "srcs": ["pip"], "evidence": []}
        old = v.DISTRO_CACHE
        try:
            v.DISTRO_CACHE = cache
            out, _ = v.resolve_distro_status([f], {"local": []})
            self.assertEqual(len(out), 1)
            self.assertEqual(out[0]["confidence"], v.CONF_CONFIRMED)
        finally:
            v.DISTRO_CACHE = old
            import shutil
            shutil.rmtree(d)

    def test_host_on_another_release_is_not_judged_by_cached_rows(self):
        """The cache holds fix rows for one release; a host reporting another
        codename is not confirmed or dropped from them."""
        d = self._dtmp()
        cache = os.path.join(d, "distro_status.json")
        with open(cache, "w") as fh:
            json.dump({"format": 2, "release": "resolute", "count": 1,
                       "fetched": _dt.datetime.now().isoformat(),
                       "fixed": {"CVE-2026-CURL": {"curl":
                                    ["8.18.0-1ubuntu2.9"]}}}, fh)
        inv = [item("curl", "8.18.0-1ubuntu2.8", "dpkg"),
               item("noble", "24.04", "os-codename")]
        f = {"cve": "CVE-2026-CURL", "product": "curl",
             "version": "8.18.0-1ubuntu2.8", "host": "local",
             "confidence": v.CONF_CONFIRMED, "srcs": ["dpkg"], "evidence": []}
        old = v.DISTRO_CACHE
        try:
            v.DISTRO_CACHE = cache
            out, applied = v.resolve_distro_status([f], {"local": inv})
            self.assertTrue(applied)
            self.assertEqual(len(out), 1)          # kept, not dropped
            self.assertEqual(out[0]["confidence"], v.CONF_POTENTIAL)
            self.assertEqual(out[0].get("distro_release"), "noble")
            self.assertIn("not authority", " ".join(out[0]["evidence"]))
        finally:
            v.DISTRO_CACHE = old
            import shutil
            shutil.rmtree(d)

    def test_host_reporting_the_cached_release_is_still_judged(self):
        d = self._dtmp()
        cache = os.path.join(d, "distro_status.json")
        with open(cache, "w") as fh:
            json.dump({"format": 2, "release": "resolute", "count": 1,
                       "fetched": _dt.datetime.now().isoformat(),
                       "fixed": {"CVE-2026-CURL": {"curl":
                                    ["8.18.0-1ubuntu2.9"]}}}, fh)
        inv = [item("curl", "8.18.0-1ubuntu2.9", "dpkg"),
               item("resolute", "26.04", "os-codename")]
        f = {"cve": "CVE-2026-CURL", "product": "curl",
             "version": "8.18.0-1ubuntu2.9", "host": "local",
             "confidence": v.CONF_CONFIRMED, "srcs": ["dpkg"], "evidence": []}
        old = v.DISTRO_CACHE
        try:
            v.DISTRO_CACHE = cache
            out, _ = v.resolve_distro_status([f], {"local": inv})
            self.assertEqual(len(out), 0)          # patched on its own release
            self.assertIsNone(f.get("distro_release"))
        finally:
            v.DISTRO_CACHE = old
            import shutil
            shutil.rmtree(d)

    def test_host_with_no_codename_is_an_assumption_and_says_so(self):
        d = self._dtmp()
        cache = os.path.join(d, "distro_status.json")
        with open(cache, "w") as fh:
            json.dump({"format": 2, "release": "resolute", "count": 1,
                       "fetched": _dt.datetime.now().isoformat(),
                       "fixed": {"CVE-2026-CURL": {"curl":
                                    ["8.18.0-1ubuntu2.9"]}}}, fh)
        inv = [item("curl", "8.18.0-1ubuntu2.8", "dpkg")]   # no codename item
        f = {"cve": "CVE-2026-CURL", "product": "curl",
             "version": "8.18.0-1ubuntu2.8", "host": "local",
             "confidence": v.CONF_CONFIRMED, "srcs": ["dpkg"], "evidence": []}
        old = v.DISTRO_CACHE
        try:
            v.DISTRO_CACHE = cache
            out, _ = v.resolve_distro_status([f], {"local": inv})
            self.assertEqual(len(out), 1)
            self.assertEqual(out[0]["confidence"], v.CONF_CONFIRMED)
            self.assertIsNone(out[0].get("distro_release"))
            self.assertIn("resolute", " ".join(out[0]["evidence"]))
        finally:
            v.DISTRO_CACHE = old
            import shutil
            shutil.rmtree(d)

    def test_tracker_verdict_is_read_for_the_host_release(self):
        d = self._dtmp()
        dcache = os.path.join(d, "distro_status.json")
        with open(dcache, "w") as fh:
            json.dump({"format": 2, "release": "resolute", "count": 0,
                       "fetched": _dt.datetime.now().isoformat(), "fixed": {}},
                      fh)
        tcache = os.path.join(d, "tracker_status.json")
        with open(tcache, "w") as fh:
            json.dump({"CVE-2026-CURL": {"fetched": "2026-12-13T00:00:00",
                                         "releases": {"noble": {"curl": [
                                             ["not-affected",
                                              "code not built in noble"]]}}}}, fh)
        inv = [item("curl", "8.18.0-1ubuntu2.8", "dpkg"),
               item("noble", "24.04", "os-codename")]
        f = {"cve": "CVE-2026-CURL", "product": "curl",
             "version": "8.18.0-1ubuntu2.8", "host": "local",
             "confidence": v.CONF_CONFIRMED, "srcs": ["dpkg"],
             "evidence": [], "score": 9.0, "kev": False}
        old_d, old_t = v.DISTRO_CACHE, v.TRACKER_CACHE
        try:
            v.DISTRO_CACHE, v.TRACKER_CACHE = dcache, tcache
            out, stats = v.verify_with_tracker([f], {"local": inv})
            self.assertEqual(len(out), 0)          # tracker dropped it
            self.assertEqual(stats.get("release_guard"), 1)
            self.assertEqual(f.get("distro_release"), "noble")
            joined = " ".join(f["evidence"])
            self.assertIn("Ubuntu tracker", joined)
            self.assertIn("noble", joined)
            self.assertNotIn("resolute", joined)
        finally:
            v.DISTRO_CACHE, v.TRACKER_CACHE = old_d, old_t
            import shutil
            shutil.rmtree(d)

    def test_cached_tracker_rows_are_not_carried_across_releases(self):
        d = self._dtmp()
        dcache = os.path.join(d, "distro_status.json")
        with open(dcache, "w") as fh:
            json.dump({"format": 2, "release": "resolute", "count": 0,
                       "fetched": _dt.datetime.now().isoformat(), "fixed": {}},
                      fh)
        tcache = os.path.join(d, "tracker_status.json")
        with open(tcache, "w") as fh:
            json.dump({"CVE-2026-CURL": {"fetched": "2026-12-13T00:00:00",
                                         "releases": {"resolute": {"curl": [
                                             ["not-affected",
                                              "code not built in resolute"]]}}}}, fh)
        mk = lambda: {  # noqa: E731
            "cve": "CVE-2026-CURL", "product": "curl", "version":
            "8.18.0-1ubuntu2.8", "host": "local",
            "confidence": v.CONF_POTENTIAL, "srcs": ["dpkg"], "evidence": [],
            "membership": "unverified", "score": 9.0}
        old_d, old_t = v.DISTRO_CACHE, v.TRACKER_CACHE
        try:
            v.DISTRO_CACHE, v.TRACKER_CACHE = dcache, tcache
            # host reports another release: the resolute rows are not authority
            f = mk()
            out, dropped, settled = v.resolve_cached_tracker_verdicts(
                [f], {"local": [item("curl", "8.18.0-1ubuntu2.8", "dpkg"),
                                item("noble", "24.04", "os-codename")]})
            self.assertEqual((dropped, settled), (0, 0))
            self.assertEqual(out[0].get("membership"), "unverified")
            self.assertEqual(out[0].get("distro_release"), "noble")
            # host reports the cached release: the rows are authority
            f = mk()
            out, dropped, settled = v.resolve_cached_tracker_verdicts(
                [f], {"local": [item("curl", "8.18.0-1ubuntu2.8", "dpkg"),
                                item("resolute", "26.04", "os-codename")]})
            self.assertEqual((dropped, settled), (1, 1))
            self.assertIn("resolute", " ".join(f["evidence"]))
        finally:
            v.DISTRO_CACHE, v.TRACKER_CACHE = old_d, old_t
            import shutil
            shutil.rmtree(d)

    def test_detection_check_module_not_loaded(self):
        d = self._dtmp()
        detfile = os.path.join(d, "detections.json")
        with open(detfile, "w") as fh:
            json.dump({"format": 1, "checks": {
                "CVE-2026-MOD": {"product": "linux_kernel", "checks": [
                    {"type": "kernel_module", "module":
                     "definitely_not_loaded_xyz", "config":
                     "CONFIG_DOES_NOT_EXIST_1234"}]}}}, fh)
        f = {"cve": "CVE-2026-MOD", "product": "linux_kernel", "version":
             "7.0.0-44-generic", "host": "local",
             "confidence": v.CONF_CONFIRMED, "srcs": ["uname"],
             "evidence": []}
        inv_map = {"local": [item("linux_kernel", "7.0.0-44-generic",
                                  "uname")]}
        old = v.DETECTIONS_FILE
        try:
            v.DETECTIONS_FILE = detfile
            out = v.apply_detection_checks([f], inv_map)
            self.assertEqual(len(out), 0)          # dropped: path absent
        finally:
            v.DETECTIONS_FILE = old
            import shutil
            shutil.rmtree(d)

    def test_detections_file_missing_is_noop(self):
        old = v.DETECTIONS_FILE
        try:
            v.DETECTIONS_FILE = "/nonexistent/detections.json"
            f = {"cve": "CVE-2026-Y", "product": "linux_kernel", "version":
                 "7.0.0-44-generic", "host": "local",
                 "confidence": v.CONF_CONFIRMED, "srcs": ["uname"],
                 "evidence": []}
            out = v.apply_detection_checks([f], {"local": [f]})
            self.assertEqual(len(out), 1)
        finally:
            v.DETECTIONS_FILE = old


class MembershipMath(unittest.TestCase):
    def test_commit_hash_bounds_cannot_be_ordered(self):
        lo = "3b3009ea8abb713b022d94fba95ec270cf6e7eae"
        hi = "011ae80c49d9bfa5b4336f8bd387cd25c7593663"
        self.assertTrue(v.is_commit_hash(hi))
        self.assertFalse(v.is_commit_hash("7.0.0"))
        # a commit id has no order against a released version: unknown, not a
        # match
        self.assertIsNone(v.version_in_range("7.0.0", start_inc=lo,
                                             end_exc=hi))

    def test_packaging_string_is_not_a_version(self):
        # Ubuntu's firefox snap shim version is packaging metadata
        self.assertFalse(v.looks_like_version("1:1snap1-0ubuntu9.1"))
        self.assertTrue(v.looks_like_version("162.0-1"))
        self.assertIsNone(v.version_in_range("1:1snap1-0ubuntu9.1",
                                             end_exc="147.0"))
        self.assertFalse(v.version_in_range("162.0-1", end_exc="147.0"))

    def test_epoch_order_and_upstream_ranges(self):
        self.assertEqual(v.dpkg_cmp("1:1.3.1", "2:1.0.0"), -1)
        self.assertEqual(v.dpkg_cmp("1:1.3.1", "1.3.1"), 1)
        # an advisory range is an upstream range: the epoch is not part of the
        # upstream version
        self.assertTrue(v.version_in_range("7:8.0.1-3ubuntu2", start_inc="8.0",
                                           end_exc="8.1"))

    def test_hash_bounded_finding_states_unverified(self):
        records = {"CVE-2026-TEST-H": rec("CVE-2026-TEST-H", [
            prod("o", "linux", "linux_kernel", "*",
                 start_inc="3b3009ea8abb713b022d94fba95ec270cf6e7eae",
                 end_exc="011ae80c49d9bfa5b4336f8bd387cd25c7593663")])}
        fnd = v.match_findings(records, UBUNTU_INV, None, "t")
        f = [x for x in fnd if x["cve"] == "CVE-2026-TEST-H"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["membership"], "unverified")
        self.assertIn("commit ids", f[0]["match_reason"])
        self.assertIn("not computable", v.membership_line(fnd))

    def test_snap_list_parse_and_shim(self):
        out = ("Name  Version  Rev  Tracking  Publisher  Notes\n"
               "firefox  162.0-1  9322  latest/stable  mozilla**  -\n"
               "core24  20261022  2307  latest/stable  canonical**  -\n")
        self.assertEqual(v.parse_snap_list(out),
                         [("firefox", "162.0-1", "snap"),
                          ("core24", "20261022", "snap")])
        self.assertTrue(v.SNAP_SHIM_RE.match("1:1snap1-0ubuntu9.1"))


class PluginCatalog(unittest.TestCase):
    """The plugin layer is a read-only observation: it states what it read, and it says
    so when it cannot decide. These tests drive the observations with canned results so
    the verdict logic is checked without touching this machine's caches."""

    def setUp(self):
        self._run_cmd = v.run_cmd
        v.run_cmd = lambda cmd, timeout=25: (0, "Python 3.14.4\n", "")

    def tearDown(self):
        v.run_cmd = self._run_cmd

    def test_catalog_resolves_product_then_catch_all(self):
        plugins = [{"id": "python-version_identity", "product": "python",
                   "kind": "version_identity"},
                   {"id": "kev-record", "product": "*", "kind": "data_fact"}]
        got = v.plugins_for("python", plugins)
        self.assertEqual([p["id"] for p in got], ["python-version_identity"])
        got = v.plugins_for("curl", plugins)
        self.assertEqual([p["id"] for p in got], ["kev-record"])

    def test_packaging_decoration_is_not_a_version_difference(self):
        self.assertEqual(v._upstream_part("10.06.0~dfsg-3ubuntu1.2"), "10.06.0")
        self.assertEqual(v._upstream_part("1:9.5-1ubuntu2+0.0.0~ubuntu25"), "9.5")
        # screen prints 4.09.01 for the same release the package calls 4.9.1
        self.assertTrue(v._plugin_version_match("4.09.01", "4.9.1-3ubuntu2"))
        self.assertFalse(v._plugin_version_match("3.14.4", "3.14.3-0ubuntu2"))
        self.assertIsNone(v._plugin_version_match("162.0-1", "1:1snap1-0ubuntu9.1"))

    def test_version_identity_verdicts(self):
        pl = {"id": "p", "product": "python", "kind": "version_identity",
             "observation": {"cmd": ["python3", "--version"]},
             "settles_membership": False}
        f = {"cve": "CVE-1", "product": "python", "version": "3.14.4",
            "srcs": ["dpkg"], "severity": "high", "host": "local"}
        verdict, ev = v.run_plugin(pl, f, [], memo={})
        self.assertEqual(verdict, "match")
        f["version"] = "3.14.3-0ubuntu2"
        verdict, ev = v.run_plugin(pl, f, [], memo={})
        self.assertEqual(verdict, "mismatch")
        # the observation runs once per scan, not once per finding
        calls = []
        v.run_cmd = lambda cmd, timeout=25: (calls.append(cmd) or (0, "Python 3.14.4", ""))
        memo = {}
        v.run_plugin(pl, f, [], memo=memo)
        v.run_plugin(pl, dict(f, version="3.14.4"), [], memo=memo)
        self.assertEqual(len(calls), 1)

    def test_program_that_names_itself_differently_is_not_the_product(self):
        pl = {"id": "sudo", "product": "sudo", "package": "sudo",
             "self_name": "sudo-rs", "kind": "version_identity",
             "observation": {"cmd": ["sudo", "-V"]}}
        v.run_cmd = lambda cmd, timeout=25: (0, "sudo-rs 0.2.13-0ubuntu1.3", "")
        verdict, ev = v.run_plugin(pl, {"cve": "CVE-1", "product": "sudo",
                                        "version": "1.9.17p2", "severity": "high",
                                        "host": "local"}, [], memo={})
        self.assertEqual(verdict, "different-program")
        self.assertIn("sudo-rs", ev)

    def test_missing_program_reports_that_it_read_nothing(self):
        pl = {"id": "cups", "product": "cups", "kind": "version_identity",
             "observation": {"cmd": ["nosuchprogram", "--version"]}}
        v.run_cmd = lambda cmd, timeout=25: (127, "", "")
        verdict, ev = v.run_plugin(pl, {"cve": "CVE-1", "product": "cups",
                                        "version": "2.2", "severity": "high",
                                        "host": "local"}, [], memo={})
        self.assertEqual(verdict, "cannot-decide")
        self.assertIn("not installed", ev)

    def test_a_remote_finding_is_not_decided_from_here(self):
        pl = {"id": "p", "product": "python", "kind": "version_identity",
             "observation": {"cmd": ["python3", "--version"]}}
        verdict, ev = v.run_plugin(pl, {"cve": "CVE-1", "product": "python",
                                        "version": "3.14.4", "severity": "high",
                                        "host": "10.0.0.5"}, [], local=False)
        self.assertEqual(verdict, "cannot-decide")
        self.assertIn("remote host", ev)
        self.assertTrue(v.plugin_host_is_local(
            {"host": "local"}))
        self.assertFalse(v.plugin_host_is_local(
            {"host": "10.0.0.5"}))

    def test_attack_path_is_scoped_to_the_cve_the_catalog_has_data_for(self):
        pl = {"id": "kernel", "product": "linux_kernel", "kind": "attack_path",
             "cves": ["CVE-2026-31431"], "observation": {"module": "algif_aead"}}
        verdict, ev = v.run_plugin(pl, {"cve": "CVE-999999", "product": "linux_kernel",
                                        "version": "7.0.0", "severity": "high",
                                        "host": "local"}, [])
        self.assertEqual(verdict, "cannot-decide")
        self.assertIn("no attack path", ev)

    def test_data_fact_says_only_what_the_file_says(self):
        import json, os, tempfile
        path = os.path.join(tempfile.mkdtemp(), "kev.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"vulnerabilities": [{"cveID": "CVE-1"}]}, fh)
        pl = {"id": "kev", "product": "*", "kind": "data_fact",
             "observation": {"file": path}, "settles_membership": False}
        f = {"cve": "CVE-1", "product": "python", "version": "3.14.4",
            "severity": "high", "host": "local"}
        verdict, ev = v.run_plugin(pl, f, [], memo={})
        self.assertEqual(verdict, "qualifies")
        self.assertIn("lists CVE-1", ev)
        pl["settles_membership"] = True
        verdict, _ = v.run_plugin(pl, f, [], memo={})
        self.assertEqual(verdict, "settled")

    def test_bounds_that_cannot_be_ordered_are_not_presented_as_matches(self):
        pl = {"id": "b", "product": "*", "kind": "version_bound"}
        f = {"cve": "CVE-1", "product": "python", "version": "3.14.4",
            "severity": "high", "host": "local", "membership": "unverified"}
        verdict, ev = v.run_plugin(pl, f, [], memo={})
        self.assertEqual(verdict, "cannot-decide")
        self.assertIn("cannot be ordered", ev)
        f["membership"] = "computed"
        verdict, ev = v.run_plugin(pl, f, [], memo={})
        self.assertEqual(verdict, "orderable")

    def test_tracker_status_plugin_is_not_authority_for_another_release(self):
        d = tempfile.mkdtemp(prefix="vscan-dt-")
        dcache = os.path.join(d, "distro_status.json")
        tcache = os.path.join(d, "tracker_status.json")
        with open(dcache, "w") as fh:
            json.dump({"format": 2, "release": "resolute", "count": 0,
                       "fetched": _dt.datetime.now().isoformat(), "fixed": {}}, fh)
        with open(tcache, "w") as fh:
            json.dump({"CVE-2026-CURL": {"fetched": "2026-12-13T00:00:00",
                                         "releases": {"resolute": {"curl": [
                                             ["released", "8.18.0-1ubuntu2.9"]]}}}}, fh)
        pl = {"id": "curl-tracker_status", "product": "curl",
             "kind": "tracker_status", "settles_membership": True,
             "observation": {"cache": "tracker_status.json",
                             "release": "resolute"}}
        f = {"cve": "CVE-2026-CURL", "product": "curl",
             "version": "8.18.0-1ubuntu2.8", "host": "local",
             "severity": "high", "srcs": ["dpkg"], "evidence": []}
        old_d, old_t = v.DISTRO_CACHE, v.TRACKER_CACHE
        try:
            v.DISTRO_CACHE, v.TRACKER_CACHE = dcache, tcache
            inv_other = [item("curl", "8.18.0-1ubuntu2.8", "dpkg"),
                         item("noble", "24.04", "os-codename")]
            verdict, ev = v.run_plugin(pl, f, inv_other, memo={})
            self.assertEqual(verdict, "cannot-decide")
            self.assertIn("this host reports noble", ev)
            # the same observation settles it for a host that reports the
            # release the observation was recorded for
            inv_same = [item("curl", "8.18.0-1ubuntu2.8", "dpkg"),
                        item("resolute", "26.04", "os-codename")]
            verdict, ev = v.run_plugin(pl, f, inv_same, memo={})
            self.assertEqual(verdict, "settled")
            self.assertIn("resolute", ev)
        finally:
            v.DISTRO_CACHE, v.TRACKER_CACHE = old_d, old_t
            import shutil
            shutil.rmtree(d)

    def test_apply_plugins_records_the_manual_step_for_medium_and_above(self):
        plugins = [{"id": "python-version_identity", "product": "python",
                    "kind": "version_identity", "severity_floor": "medium",
                    "proves": "the version the program reports about itself",
                    "manual_check": "read the tracker page for the source package",
                    "authority": "https://ubuntu.com/security/cves/<CVE>.json",
                    "observation": {"cmd": ["python3", "--version"]}}]
        det = {"format": 2, "plugins": plugins, "checks": {}}
        findings = [{"cve": "CVE-1", "product": "python", "version": "3.14.4",
                     "severity": "high", "host": "local", "srcs": ["dpkg"]},
                    {"cve": "CVE-2", "product": "python", "version": "3.14.4",
                     "severity": "low", "host": "local", "srcs": ["dpkg"]}]
        out, stats = v.apply_plugins(findings, {"local": []}, det=det)
        self.assertEqual(stats["applied"], 2)
        self.assertEqual(stats["identity"], 2)
        self.assertEqual(stats["manual"], 1)
        self.assertEqual(out[0]["plugins"][0]["manual_check"],
                         "read the tracker page for the source package")
        self.assertIsNone(out[0].get("verified_by"))

    def test_update_cve_data_records_observations_and_new_unverified_entries(self):
        det = {"format": 2, "plugins": [
            {"id": "python-version_identity", "product": "python",
             "kind": "version_identity", "verified": True,
             "observation": {"cmd": ["python3", "--version"]}}],
            "checks": {}, "manual_verification": {"release": "resolute"}}
        stats = {"catalog": 1, "applied": 3, "observations": {
            "python-version_identity": {"date": "2026-12-12", "verdicts": {"match": 2}}},
            "by_product": {"python": 2, "curl": 1}}
        updated, added = v.update_cve_data(stats, det)
        self.assertEqual(updated, 1)
        self.assertEqual(added, 1)
        new = [p for p in det["plugins"] if p["product"] == "curl"][0]
        self.assertFalse(new["verified"])
        self.assertIn("added by a run", new["manual_check"])
        # nothing already recorded as verified is changed by a run
        self.assertTrue(det["plugins"][0]["verified"])
        self.assertEqual(det["plugins"][0]["observed"]["verdicts"], {"match": 2})

    def test_plugin_line_names_what_it_could_not_decide(self):
        stats = {"catalog": 2, "applied": 5, "settled": 1, "qualifies": 1,
                 "identity": 2, "mismatch": 1, "different_program": 1,
                 "attack_path": 0, "orderable": 1, "cannot": 3, "manual": 4,
                 "remote": 2, "by_kind": {}, "by_product": {},
                 "observations": {}, "manual_checks": {}, "plugins": {}}
        line = v.plugin_line(stats)
        for needle in ("settled by an authority 1", "cannot decide the fix 1",
                       "1 did not match the recorded string",
                       "1 came from a program that names itself a different product",
                       "could not decide 3", "2 findings are about another host",
                       "medium-and-above findings carry"):
            self.assertIn(needle, line)
        self.assertIsNone(v.plugin_line({"applied": 0}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
