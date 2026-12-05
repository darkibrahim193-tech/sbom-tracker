#!/usr/bin/env python3
"""Tests for SBOM-TRACKER v3.0.2. OSV network is mocked; no live calls."""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import sbom_tracker as st  # noqa: E402

TOOL = Path(__file__).resolve().parent.parent / "sbom_tracker.py"


def write(root, name, content):
    path = Path(root) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_requirements_pinned_and_unpinned(self):
        path = write(self.root, "requirements.txt",
                     "requests==2.31.0\nflask>=2.0\nnumpy\n# comment\n"
                     "django~=4.2 ; python_version >= '3.9'\n")
        deps = {d.name: d for d in st.parse_requirements(path, "requirements.txt")}
        self.assertEqual(len(deps), 4)
        self.assertTrue(deps["requests"].pinned)
        self.assertEqual(deps["requests"].version, "2.31.0")
        self.assertFalse(deps["flask"].pinned)
        self.assertFalse(deps["numpy"].pinned)
        self.assertFalse(deps["django"].pinned)

    def test_requirements_wildcard_not_pinned(self):
        path = write(self.root, "requirements.txt", "requests==2.*\n")
        deps = st.parse_requirements(path, "requirements.txt")
        self.assertFalse(deps[0].pinned)

    def test_pipfile(self):
        path = write(self.root, "Pipfile",
                     '[packages]\nrequests = "==2.31.0"\n'
                     'flask = "*"\n\n[dev-packages]\npytest = ">=7"\n')
        deps = {d.name: d for d in st.parse_pipfile(path, "Pipfile")}
        self.assertTrue(deps["requests"].pinned)
        self.assertFalse(deps["flask"].pinned)
        self.assertIn("pytest", deps)

    def test_pipfile_lock(self):
        path = write(self.root, "Pipfile.lock", json.dumps({
            "default": {"requests": {"version": "==2.31.0"}},
            "develop": {"pytest": {"version": "==7.4.0"}}}))
        deps = st.parse_pipfile_lock(path, "Pipfile.lock")
        self.assertEqual(len(deps), 2)
        self.assertTrue(all(d.pinned and d.from_lockfile for d in deps))

    def test_pyproject_pep621_and_poetry(self):
        path = write(self.root, "pyproject.toml",
                     '[project]\nname = "demo"\n'
                     'dependencies = ["requests==2.31.0", "flask>=2.0"]\n\n'
                     '[tool.poetry.dependencies]\npython = "^3.9"\n'
                     'click = "^8.0"\n')
        deps = {d.name: d for d in st.parse_pyproject(path, "pyproject.toml")}
        self.assertTrue(deps["requests"].pinned)
        self.assertFalse(deps["flask"].pinned)
        self.assertIn("click", deps)
        self.assertNotIn("python", deps)

    def test_package_json(self):
        path = write(self.root, "package.json", json.dumps({
            "name": "demo", "license": "MIT",
            "dependencies": {"express": "^4.18.0", "lodash": "4.17.21"},
            "devDependencies": {"jest": "~29.0.0"}}))
        deps = {d.name: d for d in st.parse_package_json(path, "package.json")}
        self.assertEqual(len(deps), 3)
        self.assertTrue(deps["lodash"].pinned)
        self.assertEqual(deps["lodash"].version, "4.17.21")
        self.assertFalse(deps["express"].pinned)
        self.assertFalse(deps["jest"].pinned)

    def test_package_lock_v3_with_license_and_scope(self):
        path = write(self.root, "package-lock.json", json.dumps({
            "name": "demo", "lockfileVersion": 3,
            "packages": {
                "": {"name": "demo", "version": "1.0.0"},
                "node_modules/express": {"version": "4.18.2",
                                         "license": "MIT"},
                "node_modules/@types/node": {"version": "20.0.0",
                                             "license": "MIT"},
                "node_modules/express/node_modules/debug":
                    {"version": "2.6.9", "license": "MIT"}}}))
        deps = {d.name: d for d in st.parse_package_lock(path, "package-lock.json")}
        self.assertEqual(set(deps), {"express", "@types/node", "debug"})
        self.assertEqual(deps["express"].license, "MIT")
        self.assertTrue(all(d.pinned for d in deps.values()))

    def test_package_lock_legacy(self):
        path = write(self.root, "package-lock.json", json.dumps({
            "lockfileVersion": 1,
            "dependencies": {"express": {"version": "4.18.2",
                                         "dependencies": {
                                             "debug": {"version": "2.6.9"}}}}}))
        deps = st.parse_package_lock(path, "package-lock.json")
        self.assertEqual({d.name for d in deps}, {"express", "debug"})

    def test_go_mod(self):
        path = write(self.root, "go.mod",
                     "module example.com/demo\n\ngo 1.21\n\n"
                     "require github.com/gin-gonic/gin v1.9.1\n\n"
                     "require (\n\tgithub.com/spf13/cobra v1.8.0\n"
                     "\tgolang.org/x/crypto v0.17.0 // indirect\n)\n")
        deps = {d.name: d for d in st.parse_go_mod(path, "go.mod")}
        self.assertEqual(len(deps), 3)
        self.assertEqual(deps["github.com/gin-gonic/gin"].version, "v1.9.1")
        self.assertTrue(all(d.pinned for d in deps.values()))

    def test_cargo_toml(self):
        path = write(self.root, "Cargo.toml",
                     '[package]\nname = "demo"\n\n[dependencies]\n'
                     'serde = "1.0"\nrand = "=0.8.5"\n'
                     'tokio = { version = "1", features = ["full"] }\n')
        deps = {d.name: d for d in st.parse_cargo_toml(path, "Cargo.toml")}
        self.assertFalse(deps["serde"].pinned)  # cargo "1.0" is a range
        self.assertTrue(deps["rand"].pinned)
        self.assertEqual(deps["rand"].version, "0.8.5")
        self.assertFalse(deps["tokio"].pinned)

    def test_cargo_lock(self):
        path = write(self.root, "Cargo.lock",
                     '[[package]]\nname = "serde"\nversion = "1.0.193"\n\n'
                     '[[package]]\nname = "rand"\nversion = "0.8.5"\n')
        deps = st.parse_cargo_lock(path, "Cargo.lock")
        self.assertEqual(len(deps), 2)
        self.assertTrue(all(d.pinned and d.from_lockfile for d in deps))

    def test_composer_json_skips_platform(self):
        path = write(self.root, "composer.json", json.dumps({
            "require": {"php": ">=8.1", "ext-json": "*",
                        "guzzlehttp/guzzle": "^7.0",
                        "monolog/monolog": "3.4.0"}}))
        deps = {d.name: d for d in st.parse_composer_json(path, "composer.json")}
        self.assertEqual(set(deps), {"guzzlehttp/guzzle", "monolog/monolog"})
        self.assertTrue(deps["monolog/monolog"].pinned)
        self.assertFalse(deps["guzzlehttp/guzzle"].pinned)

    def test_composer_lock_with_license(self):
        path = write(self.root, "composer.lock", json.dumps({
            "packages": [{"name": "guzzlehttp/guzzle", "version": "7.8.0",
                          "license": ["MIT"]}],
            "packages-dev": [{"name": "phpunit/phpunit",
                              "version": "10.5.0",
                              "license": ["BSD-3-Clause"]}]}))
        deps = {d.name: d for d in st.parse_composer_lock(path, "composer.lock")}
        self.assertEqual(deps["guzzlehttp/guzzle"].license, "MIT")
        self.assertEqual(deps["phpunit/phpunit"].license, "BSD-3-Clause")
        self.assertTrue(all(d.pinned for d in deps.values()))

    def test_gemfile_and_lock(self):
        gemfile = write(self.root, "Gemfile",
                        "source 'https://rubygems.org'\n"
                        "gem 'rails', '~> 7.1'\ngem 'puma', '6.4.0'\n")
        deps = {d.name: d for d in st.parse_gemfile(gemfile, "Gemfile")}
        self.assertFalse(deps["rails"].pinned)
        self.assertTrue(deps["puma"].pinned)
        lock = write(self.root, "Gemfile.lock",
                     "GEM\n  remote: https://rubygems.org/\n  specs:\n"
                     "    rails (7.1.2)\n      activesupport (= 7.1.2)\n"
                     "    puma (6.4.0)\n\nPLATFORMS\n  ruby\n")
        locked = st.parse_gemfile_lock(lock, "Gemfile.lock")
        self.assertEqual({d.name for d in locked}, {"rails", "puma"})
        self.assertTrue(all(d.pinned for d in locked))

    def test_pom_xml_with_property(self):
        path = write(self.root, "pom.xml",
                     '<?xml version="1.0"?>\n'
                     '<project xmlns="http://maven.apache.org/POM/4.0.0">'
                     "<properties><junit.version>5.10.0</junit.version>"
                     "</properties><dependencies>"
                     "<dependency><groupId>org.junit</groupId>"
                     "<artifactId>junit-jupiter</artifactId>"
                     "<version>${junit.version}</version></dependency>"
                     "<dependency><groupId>com.google.guava</groupId>"
                     "<artifactId>guava</artifactId>"
                     "<version>[32.0,33.0)</version></dependency>"
                     "</dependencies></project>")
        deps = {d.name: d for d in st.parse_pom_xml(path, "pom.xml")}
        self.assertTrue(deps["org.junit:junit-jupiter"].pinned)
        self.assertEqual(deps["org.junit:junit-jupiter"].version, "5.10.0")
        self.assertFalse(deps["com.google.guava:guava"].pinned)

    def test_broken_manifest_does_not_crash_scan(self):
        write(self.root, "package.json", "{not json")
        write(self.root, "requirements.txt", "requests==2.31.0\n")
        scan = st.scan_project(self.root)
        self.assertEqual(len(scan["manifests"]), 2)
        self.assertEqual(len(scan["dependencies"]), 1)


class ScanAndCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def sample_project(self):
        write(self.root, "requirements.txt",
              "requests==2.31.0\nflask>=2.0\nreqeusts==1.0.0\n")
        write(self.root, "package.json", json.dumps(
            {"dependencies": {"express": "^4.18.0", "lodash": "4.17.21"}}))
        write(self.root, "node_modules/evil/package.json", json.dumps(
            {"dependencies": {"should-not-appear": "1.0.0"}}))
        write(self.root, ".git/config", "x")

    def test_scan_skips_node_modules(self):
        self.sample_project()
        scan = st.scan_project(self.root)
        names = {d.name for d in scan["dependencies"]}
        self.assertNotIn("should-not-appear", names)
        self.assertEqual(len(scan["manifests"]), 2)

    def test_unpinned_and_missing_lockfile_checks(self):
        self.sample_project()
        result, _scan = st.build_result(self.root)
        checks = result["checks"]
        unpinned_names = {d["name"] for d in checks["unpinned"]}
        self.assertEqual(unpinned_names, {"flask", "express"})
        missing = {f["manifest"] for f in checks["missing_lockfiles"]}
        self.assertIn("package.json", missing)

    def test_lockfile_present_clears_missing(self):
        write(self.root, "package.json", json.dumps(
            {"dependencies": {"express": "^4.18.0"}}))
        write(self.root, "package-lock.json", json.dumps({
            "lockfileVersion": 3,
            "packages": {"": {"name": "x"},
                         "node_modules/express": {"version": "4.18.2",
                                                  "license": "MIT"}}}))
        result, _scan = st.build_result(self.root)
        self.assertEqual(result["checks"]["missing_lockfiles"], [])

    def test_typosquat_heuristic(self):
        self.sample_project()
        result, _scan = st.build_result(self.root)
        findings = result["checks"]["typosquat_potential"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["package"], "reqeusts")
        self.assertEqual(findings[0]["similar_to"], "requests")
        self.assertEqual(findings[0]["label"], "POTENTIAL")

    def test_typosquat_exact_popular_not_flagged(self):
        dep = st.Dependency("requests", "PyPI", "requirements.txt")
        self.assertIsNone(st.typosquat_check(dep))
        dep = st.Dependency("lodash", "npm", "package.json")
        self.assertIsNone(st.typosquat_check(dep))

    def test_typosquat_separator_variant(self):
        dep = st.Dependency("beautiful-soup4", "PyPI", "requirements.txt")
        finding = st.typosquat_check(dep)
        self.assertIsNotNone(finding)
        self.assertEqual(finding["similar_to"], "beautifulsoup4")

    def test_license_summary_unknown_count(self):
        self.sample_project()
        result, _scan = st.build_result(self.root)
        checks = result["checks"]
        self.assertEqual(checks["unknown_license_count"],
                         checks["total_dependencies"])
        self.assertIn("UNKNOWN", checks["license_summary"])

    def test_duplicate_conflicting_versions(self):
        write(self.root, "requirements.txt", "requests==2.31.0\n")
        write(self.root, "sub/requirements.txt", "requests==2.28.0\n")
        result, _scan = st.build_result(self.root)
        conflicts = result["checks"]["duplicate_or_conflicting"]
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0]["versions"], ["2.28.0", "2.31.0"])

    def test_risk_score_breakdown_and_bounds(self):
        self.sample_project()
        result, _scan = st.build_result(self.root)
        risk = result["risk"]
        self.assertGreaterEqual(risk["score"], 0)
        self.assertLessEqual(risk["score"], 100)
        self.assertEqual(risk["score"], min(
            100, sum(i["points"] for i in risk["breakdown"])))
        checks_named = {i["check"] for i in risk["breakdown"]}
        self.assertIn("Unpinned / range versions", checks_named)
        self.assertIn("Typosquat-like names (POTENTIAL)", checks_named)

    def test_clean_project_low_risk(self):
        write(self.root, "package.json", json.dumps(
            {"dependencies": {"express": "4.18.2"}}))
        write(self.root, "package-lock.json", json.dumps({
            "lockfileVersion": 3,
            "packages": {"": {"name": "x"},
                         "node_modules/express": {"version": "4.18.2",
                                                  "license": "MIT"}}}))
        result, _scan = st.build_result(self.root)
        self.assertLess(result["risk"]["score"], 20)
        self.assertEqual(result["risk"]["grade"], "LOW")

    def test_empty_folder(self):
        result, _scan = st.build_result(self.root)
        self.assertEqual(result["checks"]["total_dependencies"], 0)
        self.assertEqual(result["risk"]["grade"], "NO DEPENDENCIES FOUND")


class SbomTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        write(self.root, "requirements.txt", "requests==2.31.0\nflask>=2.0\n")
        write(self.root, "package-lock.json", json.dumps({
            "lockfileVersion": 3,
            "packages": {"": {"name": "x"},
                         "node_modules/express": {"version": "4.18.2",
                                                  "license": "MIT"},
                         "node_modules/@types/node": {"version": "20.0.0",
                                                      "license": "MIT"}}}))
        self.scan = st.scan_project(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_cyclonedx_structure(self):
        sbom = st.cyclonedx_sbom(self.scan)
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["specVersion"], "1.5")
        self.assertEqual(sbom["metadata"]["tools"][0]["name"], "SBOM-TRACKER")
        self.assertEqual(sbom["metadata"]["tools"][0]["version"], "3.0.2")
        names = {c["name"] for c in sbom["components"]}
        self.assertEqual(names, {"requests", "flask", "express",
                                 "@types/node"})
        by_name = {c["name"]: c for c in sbom["components"]}
        self.assertEqual(by_name["requests"]["purl"],
                         "pkg:pypi/requests@2.31.0")
        self.assertEqual(by_name["@types/node"]["purl"],
                         "pkg:npm/%40types/node@20.0.0")
        self.assertEqual(by_name["express"]["licenses"],
                         [{"license": {"name": "MIT"}}])
        json.dumps(sbom)  # must be JSON serialisable

    def test_spdx_structure(self):
        sbom = st.spdx_sbom(self.scan)
        self.assertEqual(sbom["spdxVersion"], "SPDX-2.3")
        self.assertEqual(sbom["SPDXID"], "SPDXRef-DOCUMENT")
        self.assertIn("Tool: SBOM-TRACKER-3.0.2",
                      sbom["creationInfo"]["creators"])
        ids = [p["SPDXID"] for p in sbom["packages"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(set(sbom["documentDescribes"]), set(ids))
        by_name = {p["name"]: p for p in sbom["packages"]}
        self.assertEqual(by_name["requests"]["versionInfo"], "2.31.0")
        self.assertEqual(by_name["flask"]["licenseConcluded"], "NOASSERTION")
        json.dumps(sbom)


class OsvTests(unittest.TestCase):
    def dep(self):
        return st.Dependency("requests", "PyPI", "requirements.txt",
                             version="2.31.0", spec="==2.31.0", pinned=True)

    def test_osv_ok_mocked(self):
        payload = json.dumps({"results": [
            {"vulns": [{"id": "GHSA-xxxx-yyyy-zzzz"}]}]}).encode()

        class FakeResponse:
            def read(self):
                return payload

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def fake_opener(request, timeout=None):
            body = json.loads(request.data.decode())
            assert body["queries"][0]["package"]["name"] == "requests"
            assert body["queries"][0]["version"] == "2.31.0"
            return FakeResponse()

        result = st.osv_check([self.dep()], opener=fake_opener)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["vulnerable_packages"], 1)
        self.assertEqual(result["findings"][0]["vulnerability_ids"],
                         ["GHSA-xxxx-yyyy-zzzz"])

    def test_osv_network_failure_is_honest(self):
        def failing_opener(request, timeout=None):
            raise urllib.error.URLError("no network")

        result = st.osv_check([self.dep()], opener=failing_opener)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["findings"], [])
        self.assertIn("No vulnerability conclusion", result["detail"])

    def test_osv_no_versioned_deps(self):
        dep = st.Dependency("flask", "PyPI", "requirements.txt",
                            spec=">=2.0")
        result = st.osv_check([dep], opener=mock.Mock())
        self.assertEqual(result["status"], "no_versioned_dependencies")

    def test_osv_off_by_default(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "requirements.txt", "requests==2.31.0\n")
            result, _scan = st.build_result(root)
            self.assertFalse(result["osv"]["enabled"])
            self.assertEqual(result["osv"]["status"], "not_checked")


class ReportAndCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        write(self.root, "requirements.txt",
              "requests==2.31.0\nflask>=2.0\nreqeusts==1.0.0\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_markdown_report_contents(self):
        result, _scan = st.build_result(self.root)
        report = st.markdown_report(result)
        self.assertIn("# SBOM-TRACKER v3.0.2", report)
        self.assertIn("BLACK ZER0", report)
        self.assertIn("reqeusts", report)
        self.assertIn("POTENTIAL", report)
        self.assertIn("Honest limits", report)
        self.assertIn("not a guarantee of safety", report)

    def test_json_report_round_trip(self):
        result, _scan = st.build_result(self.root)
        loaded = json.loads(json.dumps(result))
        self.assertEqual(loaded["version"], "3.0.2")
        self.assertEqual(loaded["developer"], "BLACK ZER0")

    def test_cli_version(self):
        proc = subprocess.run([sys.executable, str(TOOL), "--version"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("SBOM-TRACKER v3.0.2", proc.stdout)

    def test_cli_help(self):
        proc = subprocess.run([sys.executable, str(TOOL), "--help"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--osv", proc.stdout)
        self.assertIn("--format", proc.stdout)

    def test_cli_scan_json_and_output_file(self):
        out = os.path.join(self.root, "report.json")
        proc = subprocess.run(
            [sys.executable, str(TOOL), self.root, "--format", "json",
             "--output", out], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(Path(out).read_text())
        self.assertEqual(data["checks"]["total_dependencies"], 3)

    def test_cli_cyclonedx_stdout(self):
        proc = subprocess.run(
            [sys.executable, str(TOOL), self.root, "--format", "cyclonedx"],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["bomFormat"], "CycloneDX")

    def test_cli_missing_folder_exit_code(self):
        proc = subprocess.run(
            [sys.executable, str(TOOL), os.path.join(self.root, "nope")],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)

    def test_menu_exit_and_header(self):
        buffer = io.StringIO()
        with mock.patch("builtins.input", side_effect=["00"]):
            with redirect_stdout(buffer):
                st.interactive_menu()
        output = buffer.getvalue()
        self.assertIn("SBOM-TRACKER", output)
        self.assertIn("v3.0.2", output)
        self.assertIn("BLACK ZER0", output)
        self.assertIn("https://github.com/BLACK-ZER-0", output)
        self.assertIn("@I_am_Black_zEro", output)
        self.assertIn("[00]", output)
        self.assertIn("Exiting", output)

    def test_menu_scan_flow(self):
        buffer = io.StringIO()
        answers = iter(["01", self.root, "06", "00"])
        with mock.patch("builtins.input", side_effect=lambda prompt="": next(answers)):
            with redirect_stdout(buffer):
                st.interactive_menu()
        output = buffer.getvalue()
        self.assertIn("SCAN SUMMARY", output)
        self.assertIn("POTENTIAL typosquat: reqeusts", output)

    def test_menu_osv_declined_stays_offline(self):
        buffer = io.StringIO()
        answers = iter(["02", self.root, "n", "00"])
        with mock.patch("builtins.input", side_effect=lambda prompt="": next(answers)):
            with mock.patch.object(st, "osv_check") as osv_mock:
                with redirect_stdout(buffer):
                    st.interactive_menu()
        osv_mock.assert_not_called()
        self.assertIn("OSV skipped", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
