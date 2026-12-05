#!/usr/bin/env python3
"""
SBOM-TRACKER v3.0.2 - Supply Chain Checker
Developer: BLACK ZER0
GitHub   : https://github.com/BLACK-ZER-0
Telegram : @I_am_Black_zEro

Scans a project folder for dependency manifests, builds an SBOM
(CycloneDX / SPDX), and checks supply-chain hygiene: unpinned versions,
missing lockfiles, typosquat-like package names (heuristic), license
coverage, and duplicate/conflicting versions. An optional online
vulnerability check uses the OSV API and only runs when explicitly
enabled. Standard library only. English only.

Honest limits: this is a manifest-based static check. It does not
inspect package code, does not prove a dependency is safe, and a clean
report is not a guarantee of safety.
"""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11 fallback parsers are used
    tomllib = None

VERSION = "3.0.2"
TOOL_NAME = "SBOM-TRACKER"
DEVELOPER = "BLACK ZER0"
GITHUB = "https://github.com/BLACK-ZER-0"
TELEGRAM = "@I_am_Black_zEro"
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"

LIMITS_TEXT = (
    "Manifest-based static check only. SBOM-TRACKER reads dependency "
    "manifests and lockfiles; it does not inspect package code, verify "
    "signatures, or prove any dependency is safe. Typosquat findings are "
    "a heuristic and are labelled POTENTIAL. A clean report is not a "
    "guarantee of safety."
)

# ---------------------------------------------------------------------------
# Terminal colours (ISF style: red borders, cyan labels, yellow numbers)
# ---------------------------------------------------------------------------

_USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(code, text):
    if not _USE_COLOR:
        return text
    return "\033[%sm%s\033[0m" % (code, text)


def red(text):
    return _c("91", text)


def cyan(text):
    return _c("96", text)


def yellow(text):
    return _c("93", text)


def green(text):
    return _c("92", text)


def bold(text):
    return _c("1", text)


BOX_WIDTH = 48  # narrow enough for a phone terminal


def _box_line(content=""):
    """One line inside the red box; content may contain colour codes."""
    plain = re.sub(r"\033\[[0-9;]*m", "", content)
    pad = BOX_WIDTH - 2 - len(plain)
    if pad < 0:
        content = plain[: BOX_WIDTH - 2]
        pad = 0
    return red("|") + content + " " * pad + red("|")


def print_header():
    inner = BOX_WIDTH - 2
    print(red("+" + "=" * inner + "+"))
    print(_box_line(bold(red(TOOL_NAME.center(inner)))))
    print(_box_line(cyan("Supply Chain Checker".center(inner))))
    print(red("+" + "-" * inner + "+"))
    rows = [
        ("Version", "v" + VERSION),
        ("Developer", DEVELOPER),
        ("GitHub", GITHUB),
        ("Telegram", TELEGRAM),
    ]
    for label, value in rows:
        print(_box_line(" " + cyan(label.ljust(10)) + ": " + yellow(value)))
    print(red("+" + "=" * inner + "+"))


MENU_ITEMS = [
    ("01", "Scan Project Folder"),
    ("02", "Scan + OSV Vuln Check (Online)"),
    ("03", "Generate CycloneDX SBOM"),
    ("04", "Generate SPDX SBOM"),
    ("05", "Export JSON + Markdown Report"),
    ("06", "View Last Scan Summary"),
    ("07", "About / Honest Limits"),
    ("00", "Exit"),
]


def print_menu():
    inner = BOX_WIDTH - 2
    print(red("+" + "-" * inner + "+"))
    for number, label in MENU_ITEMS:
        print(_box_line("  [" + yellow(number) + "] " + cyan(label)))
    print(red("+" + "-" * inner + "+"))


# ---------------------------------------------------------------------------
# Dependency model
# ---------------------------------------------------------------------------


@dataclass
class Dependency:
    name: str
    ecosystem: str
    source: str  # manifest path relative to scanned root
    version: str = None  # resolved/exact version when known
    spec: str = ""  # raw version spec from the manifest
    license: str = None
    pinned: bool = False
    from_lockfile: bool = False

    def key(self):
        return (self.ecosystem, normalize_name(self.ecosystem, self.name))


def normalize_name(ecosystem, name):
    name = (name or "").strip().lower()
    if ecosystem == "PyPI":
        name = re.sub(r"[-_.]+", "-", name)
    return name


_EXACT_SEMVER = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def is_exact_version(spec):
    return bool(_EXACT_SEMVER.match((spec or "").strip()))


# ---------------------------------------------------------------------------
# Manifest parsers. Each returns a list[Dependency].
# ---------------------------------------------------------------------------


def parse_python_requirement(text):
    """Parse one PEP 508 requirement string. Returns (name, spec, version, pinned) or None."""
    text = text.strip()
    if not text or text.startswith("#"):
        return None
    # Drop environment markers and inline comments (keep URL fragments).
    text = text.split(";")[0].strip()
    if " #" in text and "://" not in text:
        text = text.split(" #")[0].strip()
    if text.startswith("-"):
        # pip options: only handle editable installs with #egg=name
        m = re.search(r"#egg=([A-Za-z0-9_.-]+)", text)
        if m:
            return (m.group(1), text, None, False)
        return None
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]|[A-Za-z0-9])"
                 r"(\[[^\]]*\])?\s*(.*)$", text)
    if not m:
        return None
    name, _extras, spec = m.group(1), m.group(2), m.group(3).strip()
    if spec.startswith("@"):  # direct URL reference
        return (name, spec, None, False)
    version = None
    pinned = False
    if spec.startswith("==") and "*" not in spec and "," not in spec:
        version = spec[2:].strip()
        pinned = True
    elif spec.startswith("==="):
        version = spec[3:].strip()
        pinned = True
    return (name, spec, version, pinned)


def parse_requirements(path, rel):
    deps = []
    for line in _read_text(path).splitlines():
        parsed = parse_python_requirement(line)
        if parsed:
            name, spec, version, pinned = parsed
            deps.append(Dependency(name, "PyPI", rel, version, spec,
                                   pinned=pinned))
    return deps


def _read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _load_toml(path):
    if tomllib is None:
        return None
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except (OSError, ValueError):
        return None


def _toml_fallback_sections(text):
    """Very small TOML subset: [section] + key = "value" / key = {..} lines."""
    sections = {}
    current = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^\[([^\]]+)\]$", line)
        if m:
            current = m.group(1).strip()
            sections.setdefault(current, {})
            continue
        m = re.match(r'^"?([A-Za-z0-9_.\-/]+)"?\s*=\s*(.+)$', line)
        if m and current:
            sections[current][m.group(1)] = m.group(2).strip()
    return sections


def _spec_from_toml_value(value):
    """Extract a version spec string from a TOML dep value (str/dict/raw)."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return str(value.get("version", "") or "")
    text = str(value)
    m = re.search(r'version\s*=\s*"([^"]*)"', text)
    if m:
        return m.group(1)
    m = re.match(r'^"([^"]*)"$', text)
    return m.group(1) if m else text


def _pypi_dep_from_spec(name, spec, rel, from_lockfile=False):
    spec = (spec or "").strip()
    version = None
    pinned = False
    if spec.startswith("==") and "*" not in spec:
        version, pinned = spec[2:].strip(), True
    elif is_exact_version(spec) or re.match(r"^\d+(\.\d+)*$", spec):
        # A bare exact version in Pipfile/poetry style still allows
        # compatible updates in some tools, so only == counts as pinned
        # for PyPI manifests. Lockfiles pass from_lockfile=True.
        if from_lockfile:
            version, pinned = spec, True
    return Dependency(name, "PyPI", rel, version, spec, pinned=pinned,
                      from_lockfile=from_lockfile)


def parse_pipfile(path, rel):
    deps = []
    data = _load_toml(path)
    if data is not None:
        for section in ("packages", "dev-packages"):
            for name, value in (data.get(section) or {}).items():
                if name.lower() == "python":
                    continue
                deps.append(_pypi_dep_from_spec(
                    name, _spec_from_toml_value(value), rel))
        return deps
    sections = _toml_fallback_sections(_read_text(path))
    for section in ("packages", "dev-packages"):
        for name, raw in sections.get(section, {}).items():
            if name.lower() == "python":
                continue
            deps.append(_pypi_dep_from_spec(
                name, _spec_from_toml_value(raw), rel))
    return deps


def parse_pipfile_lock(path, rel):
    deps = []
    try:
        data = json.loads(_read_text(path) or "{}")
    except ValueError:
        return deps
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            spec = ""
            if isinstance(info, dict):
                spec = str(info.get("version", "") or "")
            dep = _pypi_dep_from_spec(name, spec, rel, from_lockfile=True)
            deps.append(dep)
    return deps


def parse_pyproject(path, rel):
    deps = []
    data = _load_toml(path)
    if data is None:
        # Fallback: pull quoted requirement strings from dependencies lists.
        text = _read_text(path)
        for m in re.finditer(r"dependencies\s*=\s*\[(.*?)\]", text, re.S):
            for item in re.findall(r'"([^"]+)"', m.group(1)):
                parsed = parse_python_requirement(item)
                if parsed:
                    name, spec, version, pinned = parsed
                    deps.append(Dependency(name, "PyPI", rel, version, spec,
                                           pinned=pinned))
        return deps
    project = data.get("project") or {}
    for item in project.get("dependencies") or []:
        parsed = parse_python_requirement(str(item))
        if parsed:
            name, spec, version, pinned = parsed
            deps.append(Dependency(name, "PyPI", rel, version, spec,
                                   pinned=pinned))
    for group in (project.get("optional-dependencies") or {}).values():
        for item in group or []:
            parsed = parse_python_requirement(str(item))
            if parsed:
                name, spec, version, pinned = parsed
                deps.append(Dependency(name, "PyPI", rel, version, spec,
                                       pinned=pinned))
    poetry = ((data.get("tool") or {}).get("poetry") or {})
    for section in ("dependencies", "dev-dependencies"):
        for name, value in (poetry.get(section) or {}).items():
            if name.lower() == "python":
                continue
            deps.append(_pypi_dep_from_spec(
                name, _spec_from_toml_value(value), rel))
    for group in ((poetry.get("group") or {}).values()):
        for name, value in ((group or {}).get("dependencies") or {}).items():
            if name.lower() == "python":
                continue
            deps.append(_pypi_dep_from_spec(
                name, _spec_from_toml_value(value), rel))
    return deps


def parse_poetry_lock(path, rel):
    deps = []
    data = _load_toml(path)
    if data is not None:
        for pkg in data.get("package") or []:
            name = pkg.get("name")
            version = pkg.get("version")
            if name:
                deps.append(Dependency(name, "PyPI", rel, version,
                                       "==" + version if version else "",
                                       pinned=bool(version),
                                       from_lockfile=True))
        return deps
    for block in re.split(r"\[\[package\]\]", _read_text(path))[1:]:
        name_m = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        ver_m = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if name_m:
            version = ver_m.group(1) if ver_m else None
            deps.append(Dependency(name_m.group(1), "PyPI", rel, version,
                                   "==" + version if version else "",
                                   pinned=bool(version), from_lockfile=True))
    return deps


def _npm_dep(name, spec, rel, license_=None, from_lockfile=False):
    spec = str(spec or "").strip()
    pinned = is_exact_version(spec)
    version = spec.lstrip("v") if pinned else None
    if from_lockfile and spec:
        version, pinned = spec, True
    return Dependency(name, "npm", rel, version, spec, license=license_,
                      pinned=pinned, from_lockfile=from_lockfile)


def parse_package_json(path, rel):
    deps = []
    try:
        data = json.loads(_read_text(path) or "{}")
    except ValueError:
        return deps
    for section in ("dependencies", "devDependencies", "peerDependencies",
                    "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            deps.append(_npm_dep(name, spec, rel))
    return deps


def parse_package_lock(path, rel):
    deps = []
    try:
        data = json.loads(_read_text(path) or "{}")
    except ValueError:
        return deps
    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        for key, info in packages.items():
            if not key or not isinstance(info, dict):
                continue  # root package entry
            marker = "node_modules/"
            idx = key.rfind(marker)
            name = key[idx + len(marker):] if idx >= 0 else key
            version = info.get("version")
            if not name or not version:
                continue
            deps.append(_npm_dep(name, version, rel,
                                 license_=info.get("license"),
                                 from_lockfile=True))
        return deps

    def walk(tree):
        for name, info in (tree or {}).items():
            if not isinstance(info, dict):
                continue
            version = info.get("version")
            if version:
                deps.append(_npm_dep(name, version, rel,
                                     from_lockfile=True))
            walk(info.get("dependencies"))

    walk(data.get("dependencies"))
    return deps


def parse_go_mod(path, rel):
    deps = []
    in_block = False
    for raw in _read_text(path).splitlines():
        line = raw.split("//")[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        target = None
        if in_block:
            target = line
        elif line.startswith("require "):
            target = line[len("require "):].strip()
        if target:
            parts = target.split()
            if len(parts) >= 2:
                name, version = parts[0], parts[1]
                deps.append(Dependency(name, "Go", rel, version, version,
                                       pinned=True))
    return deps


def _cargo_dep(name, spec, rel):
    spec = (spec or "").strip()
    pinned = spec.startswith("=") and is_exact_version(spec[1:].strip())
    version = spec[1:].strip() if pinned else None
    return Dependency(name, "crates.io", rel, version, spec, pinned=pinned)


def parse_cargo_toml(path, rel):
    deps = []
    data = _load_toml(path)
    if data is not None:
        for section in ("dependencies", "dev-dependencies",
                        "build-dependencies"):
            for name, value in (data.get(section) or {}).items():
                real_name = name
                if isinstance(value, dict) and value.get("package"):
                    real_name = str(value["package"])
                deps.append(_cargo_dep(real_name,
                                       _spec_from_toml_value(value), rel))
        return deps
    sections = _toml_fallback_sections(_read_text(path))
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        for name, raw in sections.get(section, {}).items():
            deps.append(_cargo_dep(name, _spec_from_toml_value(raw), rel))
    return deps


def parse_cargo_lock(path, rel):
    deps = []
    data = _load_toml(path)
    if data is not None:
        for pkg in data.get("package") or []:
            name, version = pkg.get("name"), pkg.get("version")
            if name:
                deps.append(Dependency(name, "crates.io", rel, version,
                                       version or "", pinned=bool(version),
                                       from_lockfile=True))
        return deps
    for block in re.split(r"\[\[package\]\]", _read_text(path))[1:]:
        name_m = re.search(r'^name\s*=\s*"([^"]+)"', block, re.M)
        ver_m = re.search(r'^version\s*=\s*"([^"]+)"', block, re.M)
        if name_m:
            version = ver_m.group(1) if ver_m else None
            deps.append(Dependency(name_m.group(1), "crates.io", rel,
                                   version, version or "",
                                   pinned=bool(version), from_lockfile=True))
    return deps


def _is_php_platform(name):
    name = name.lower()
    return name in ("php", "hhvm") or name.startswith(("ext-", "lib-"))


def _composer_dep(name, spec, rel, license_=None, from_lockfile=False):
    spec = str(spec or "").strip()
    pinned = is_exact_version(spec) or bool(
        re.match(r"^v?\d+\.\d+\.\d+\.\d+$", spec))
    version = spec if pinned else None
    if from_lockfile and spec:
        version, pinned = spec, True
    return Dependency(name, "Packagist", rel, version, spec,
                      license=license_, pinned=pinned,
                      from_lockfile=from_lockfile)


def parse_composer_json(path, rel):
    deps = []
    try:
        data = json.loads(_read_text(path) or "{}")
    except ValueError:
        return deps
    for section in ("require", "require-dev"):
        for name, spec in (data.get(section) or {}).items():
            if _is_php_platform(name):
                continue
            deps.append(_composer_dep(name, spec, rel))
    return deps


def parse_composer_lock(path, rel):
    deps = []
    try:
        data = json.loads(_read_text(path) or "{}")
    except ValueError:
        return deps
    for section in ("packages", "packages-dev"):
        for pkg in data.get(section) or []:
            name = pkg.get("name")
            if not name or _is_php_platform(name):
                continue
            license_ = pkg.get("license")
            if isinstance(license_, list):
                license_ = ", ".join(str(x) for x in license_) or None
            deps.append(_composer_dep(name, pkg.get("version", ""), rel,
                                      license_=license_, from_lockfile=True))
    return deps


def parse_gemfile(path, rel):
    deps = []
    for raw in _read_text(path).splitlines():
        line = raw.split("#")[0].strip()
        m = re.match(r"""^gem\s+['"]([^'"]+)['"]\s*(?:,\s*['"]([^'"]+)['"])?""",
                     line)
        if m:
            spec = (m.group(2) or "").strip()
            pinned = is_exact_version(spec)
            deps.append(Dependency(m.group(1), "RubyGems", rel,
                                   spec if pinned else None, spec,
                                   pinned=pinned))
    return deps


def parse_gemfile_lock(path, rel):
    deps = []
    in_specs = False
    for raw in _read_text(path).splitlines():
        if re.match(r"^\s{2}specs:\s*$", raw):
            in_specs = True
            continue
        if in_specs:
            if raw.strip() == "":
                continue
            if not raw.startswith("    "):
                in_specs = False
                continue
            # Top-level locked gems are indented by exactly 4 spaces;
            # their own dependencies are indented deeper.
            if raw.startswith("      "):
                continue
            m = re.match(r"^\s{4}([A-Za-z0-9_.\-]+)\s+\(([^)]+)\)", raw)
            if m:
                version = m.group(2).split("-")[0].strip()
                deps.append(Dependency(m.group(1), "RubyGems", rel, version,
                                       version, pinned=True,
                                       from_lockfile=True))
    return deps


def _xml_local(tag):
    return tag.rsplit("}", 1)[-1]


def parse_pom_xml(path, rel):
    deps = []
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        return deps
    properties = {}
    for elem in root.iter():
        if _xml_local(elem.tag) == "properties":
            for child in elem:
                properties[_xml_local(child.tag)] = (child.text or "").strip()

    def resolve(value):
        value = (value or "").strip()
        m = re.match(r"^\$\{([^}]+)\}$", value)
        if m:
            return properties.get(m.group(1), value)
        return value

    for elem in root.iter():
        if _xml_local(elem.tag) != "dependency":
            continue
        fields = {}
        for child in elem:
            fields[_xml_local(child.tag)] = (child.text or "").strip()
        group = resolve(fields.get("groupId", ""))
        artifact = resolve(fields.get("artifactId", ""))
        if not artifact:
            continue
        spec = resolve(fields.get("version", ""))
        name = "%s:%s" % (group, artifact) if group else artifact
        pinned = bool(spec) and not spec.startswith(("[", "(")) \
            and "SNAPSHOT" not in spec and "${" not in spec
        deps.append(Dependency(name, "Maven", rel,
                               spec if pinned else None, spec, pinned=pinned))
    return deps


MANIFEST_PARSERS = {
    "Pipfile": parse_pipfile,
    "Pipfile.lock": parse_pipfile_lock,
    "pyproject.toml": parse_pyproject,
    "poetry.lock": parse_poetry_lock,
    "package.json": parse_package_json,
    "package-lock.json": parse_package_lock,
    "go.mod": parse_go_mod,
    "Cargo.toml": parse_cargo_toml,
    "Cargo.lock": parse_cargo_lock,
    "composer.json": parse_composer_json,
    "composer.lock": parse_composer_lock,
    "Gemfile": parse_gemfile,
    "Gemfile.lock": parse_gemfile_lock,
    "pom.xml": parse_pom_xml,
}

# Lock/checksum files whose mere presence matters for the lockfile check.
LOCKFILE_PRESENCE = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock",
    "Cargo.lock", "Pipfile.lock", "poetry.lock", "uv.lock",
    "Gemfile.lock", "go.sum",
}

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env",
    "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", "vendor",
    "target", "dist", "build", ".idea", ".vscode",
}


def _is_manifest(filename):
    if filename in MANIFEST_PARSERS:
        return True
    return filename.startswith("requirements") and filename.endswith(".txt")


def scan_project(root):
    """Walk root, parse every manifest found. Returns a scan dict."""
    root = Path(root)
    dependencies = []
    manifests = []
    present = set()  # relative paths of lock/checksum files seen
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS
                             and not d.startswith(".git"))
        for filename in sorted(filenames):
            full = Path(dirpath) / filename
            try:
                rel = str(full.relative_to(root))
            except ValueError:
                rel = str(full)
            if filename in LOCKFILE_PRESENCE:
                present.add(rel)
            if not _is_manifest(filename):
                continue
            if filename.startswith("requirements") \
                    and filename.endswith(".txt"):
                parser = parse_requirements
            else:
                parser = MANIFEST_PARSERS[filename]
            try:
                found = parser(full, rel)
            except Exception:  # a broken manifest must not kill the scan
                found = []
            dependencies.extend(found)
            manifests.append({"path": rel, "type": filename,
                              "dependencies": len(found)})
    return {"root": str(root), "manifests": manifests,
            "dependencies": dependencies, "lockfiles_present": present}


# ---------------------------------------------------------------------------
# Supply-chain checks
# ---------------------------------------------------------------------------

POPULAR_PACKAGES = {
    "PyPI": [
        "requests", "urllib3", "certifi", "charset-normalizer", "idna",
        "setuptools", "pip", "wheel", "numpy", "pandas", "django",
        "flask", "fastapi", "pytest", "sqlalchemy", "pillow", "boto3",
        "botocore", "pyyaml", "cryptography", "click", "jinja2",
        "werkzeug", "pydantic", "aiohttp", "httpx", "beautifulsoup4",
        "lxml", "scipy", "matplotlib", "tensorflow", "torch",
        "scikit-learn", "python-dateutil", "six", "typing-extensions",
        "packaging", "colorama", "tqdm", "redis", "celery", "gunicorn",
        "uvicorn", "starlette", "paramiko", "pyopenssl", "openpyxl",
    ],
    "npm": [
        "react", "react-dom", "express", "lodash", "axios", "chalk",
        "commander", "debug", "moment", "underscore", "request",
        "async", "fs-extra", "glob", "mkdirp", "rimraf", "yargs",
        "semver", "uuid", "dotenv", "cors", "body-parser", "mongoose",
        "socket.io", "webpack", "typescript", "eslint", "prettier",
        "jest", "mocha", "vue", "angular", "next", "tailwindcss",
        "jsonwebtoken", "bcrypt", "passport", "mysql", "pg", "redis",
        "cheerio", "puppeteer", "nodemon", "inquirer", "ora", "ws",
    ],
    "crates.io": [
        "serde", "serde-json", "tokio", "rand", "regex", "clap", "log",
        "anyhow", "thiserror", "reqwest", "hyper", "actix-web", "axum",
        "syn", "quote", "proc-macro2", "libc", "cfg-if", "once-cell",
        "lazy-static", "itertools", "chrono", "uuid", "url", "base64",
        "sha2", "hmac", "futures", "tracing", "bytes", "mio",
    ],
    "Go": [
        "github.com/gin-gonic/gin", "github.com/gorilla/mux",
        "github.com/labstack/echo", "github.com/spf13/cobra",
        "github.com/spf13/viper", "github.com/stretchr/testify",
        "github.com/sirupsen/logrus", "go.uber.org/zap",
        "google.golang.org/grpc", "gorm.io/gorm",
        "github.com/go-redis/redis", "github.com/dgrijalva/jwt-go",
        "github.com/golang-jwt/jwt", "golang.org/x/crypto",
        "golang.org/x/net", "github.com/pkg/errors",
    ],
    "Packagist": [
        "laravel/framework", "symfony/console", "guzzlehttp/guzzle",
        "monolog/monolog", "phpunit/phpunit", "nesbot/carbon",
        "doctrine/orm", "twig/twig", "vlucas/phpdotenv",
        "ramsey/uuid", "league/flysystem", "predis/predis",
        "phpmailer/phpmailer", "intervention/image",
    ],
    "RubyGems": [
        "rails", "rake", "bundler", "rspec", "devise", "sidekiq",
        "puma", "nokogiri", "faraday", "httparty", "sinatra", "pg",
        "mysql2", "redis", "jwt", "bcrypt", "capybara", "factory-bot",
        "rubocop", "pry", "dotenv", "aws-sdk", "stripe", "twilio-ruby",
    ],
}


def levenshtein(a, b, limit=2):
    """Edit distance with early exit; returns limit+1 when exceeded."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        row_min = i
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            value = min(previous[j] + 1, current[j - 1] + 1,
                        previous[j - 1] + cost)
            current.append(value)
            row_min = min(row_min, value)
        if row_min > limit:
            return limit + 1
        previous = current
    return previous[-1]


def _squash(name):
    return re.sub(r"[-_./@]+", "", name.lower())


def typosquat_check(dep):
    """Return a finding dict if dep name looks like a popular package."""
    popular = POPULAR_PACKAGES.get(dep.ecosystem)
    if not popular:
        return None
    name = dep.name.lower()
    # Strip npm scope for comparison of the bare name too.
    bare = name.split("/")[-1] if dep.ecosystem == "npm" else name
    for candidate in popular:
        cand = candidate.lower()
        if name == cand or bare == cand:
            return None  # it IS the popular package
    best = None
    for candidate in popular:
        cand = candidate.lower()
        cand_bare = cand.split("/")[-1]
        for probe, target in ((name, cand), (bare, cand_bare)):
            if _squash(probe) == _squash(target) and probe != target:
                return {"package": dep.name, "ecosystem": dep.ecosystem,
                        "similar_to": candidate, "distance": 0,
                        "reason": "separator variant of a popular name",
                        "source": dep.source, "label": "POTENTIAL"}
            limit = 1 if len(target) < 6 else 2
            dist = levenshtein(probe, target, limit=limit)
            if dist <= limit and (best is None or dist < best[0]):
                best = (dist, candidate)
    if best:
        return {"package": dep.name, "ecosystem": dep.ecosystem,
                "similar_to": best[1], "distance": best[0],
                "reason": "edit distance %d from a popular name" % best[0],
                "source": dep.source, "label": "POTENTIAL"}
    return None


LOCKFILE_RULES = [
    # manifest name, acceptable lockfiles in same folder, label
    ("package.json", ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"),
     "npm lockfile"),
    ("composer.json", ("composer.lock",), "composer.lock"),
    ("Cargo.toml", ("Cargo.lock",), "Cargo.lock"),
    ("Pipfile", ("Pipfile.lock",), "Pipfile.lock"),
    ("Gemfile", ("Gemfile.lock",), "Gemfile.lock"),
    ("go.mod", ("go.sum",), "go.sum checksum file"),
    ("pyproject.toml", ("poetry.lock", "uv.lock"), "Python lockfile"),
]


def check_missing_lockfiles(manifests, lockfiles_present):
    findings = []
    present_by_dir = defaultdict(set)
    for rel in lockfiles_present:
        present_by_dir[os.path.dirname(rel)].add(os.path.basename(rel))
    for manifest in manifests:
        rel = manifest["path"]
        folder = os.path.dirname(rel)
        for name, acceptable, label in LOCKFILE_RULES:
            if manifest["type"] != name:
                continue
            if not (present_by_dir.get(folder, set()) & set(acceptable)):
                findings.append({
                    "manifest": rel,
                    "missing": label,
                    "detail": "%s has no %s next to it; resolved "
                              "versions can drift between installs."
                              % (rel, label),
                })
    return findings


def check_duplicates(dependencies):
    groups = defaultdict(list)
    for dep in dependencies:
        groups[dep.key()].append(dep)
    findings = []
    for (ecosystem, name), deps in sorted(groups.items()):
        versions = sorted({d.version for d in deps if d.version})
        specs = sorted({d.spec for d in deps if d.spec})
        if len(versions) > 1:
            findings.append({
                "package": deps[0].name, "ecosystem": ecosystem,
                "versions": versions,
                "sources": sorted({d.source for d in deps}),
                "detail": "Multiple resolved versions of the same "
                          "package are present.",
            })
        elif len(specs) > 1 and len({d.source for d in deps}) > 1:
            findings.append({
                "package": deps[0].name, "ecosystem": ecosystem,
                "versions": versions, "specs": specs,
                "sources": sorted({d.source for d in deps}),
                "detail": "Declared with different version specs in "
                          "different manifests.",
            })
    return findings


def analyze(scan):
    dependencies = scan["dependencies"]
    unpinned = [d for d in dependencies
                if not d.pinned and not d.from_lockfile]
    missing_lockfiles = check_missing_lockfiles(
        scan["manifests"], scan["lockfiles_present"])

    typosquats = []
    seen = set()
    for dep in dependencies:
        marker = dep.key()
        if marker in seen:
            continue
        seen.add(marker)
        finding = typosquat_check(dep)
        if finding:
            typosquats.append(finding)

    licenses = Counter(d.license or "UNKNOWN" for d in dependencies)
    unknown_license = licenses.get("UNKNOWN", 0)
    duplicates = check_duplicates(dependencies)

    return {
        "total_dependencies": len(dependencies),
        "unpinned": [asdict(d) for d in unpinned],
        "unpinned_count": len(unpinned),
        "missing_lockfiles": missing_lockfiles,
        "typosquat_potential": typosquats,
        "license_summary": dict(sorted(licenses.items())),
        "unknown_license_count": unknown_license,
        "duplicate_or_conflicting": duplicates,
    }


def risk_score(checks, osv_result=None):
    """0-100, higher = riskier. Returns (score, grade, breakdown list)."""
    breakdown = []
    total = checks["total_dependencies"]
    declared = max(total, 1)

    unpinned_ratio = checks["unpinned_count"] / declared
    points = round(25 * unpinned_ratio)
    breakdown.append({"check": "Unpinned / range versions",
                      "points": points, "max": 25,
                      "detail": "%d of %d dependencies are not pinned "
                                "to an exact version."
                                % (checks["unpinned_count"], total)})

    missing = len(checks["missing_lockfiles"])
    points = min(15, 5 * missing)
    breakdown.append({"check": "Missing lockfiles", "points": points,
                      "max": 15,
                      "detail": "%d manifest(s) without a lockfile."
                                % missing})

    typo = len(checks["typosquat_potential"])
    points = min(30, 15 * typo)
    breakdown.append({"check": "Typosquat-like names (POTENTIAL)",
                      "points": points, "max": 30,
                      "detail": "%d package name(s) look like a popular "
                                "package. Heuristic only - verify each "
                                "one manually." % typo})

    conflicts = len(checks["duplicate_or_conflicting"])
    points = min(20, 10 * conflicts)
    breakdown.append({"check": "Duplicate / conflicting versions",
                      "points": points, "max": 20,
                      "detail": "%d package(s) with conflicting "
                                "versions or specs." % conflicts})

    unknown_ratio = checks["unknown_license_count"] / declared
    points = round(10 * unknown_ratio)
    breakdown.append({"check": "Unknown licenses", "points": points,
                      "max": 10,
                      "detail": "%d of %d dependencies carry no license "
                                "information in their manifest/lockfile."
                                % (checks["unknown_license_count"], total)})

    if osv_result and osv_result.get("status") == "ok":
        vuln_pkgs = osv_result.get("vulnerable_packages", 0)
        points = min(30, 10 * vuln_pkgs)
        breakdown.append({"check": "Known vulnerabilities (OSV)",
                          "points": points, "max": 30,
                          "detail": "%d package version(s) have known "
                                    "vulnerabilities in OSV." % vuln_pkgs})
    elif osv_result and osv_result.get("enabled"):
        breakdown.append({"check": "Known vulnerabilities (OSV)",
                          "points": 0, "max": 30,
                          "detail": "OSV check did not complete (%s); "
                                    "not scored."
                                    % osv_result.get("status", "unknown")})
    else:
        breakdown.append({"check": "Known vulnerabilities (OSV)",
                          "points": 0, "max": 30,
                          "detail": "Not checked (offline default). "
                                    "Enable --osv to include it."})

    score = min(100, sum(item["points"] for item in breakdown))
    if total == 0:
        grade = "NO DEPENDENCIES FOUND"
    elif score < 20:
        grade = "LOW"
    elif score < 40:
        grade = "MODERATE"
    elif score < 60:
        grade = "HIGH"
    else:
        grade = "CRITICAL"
    return score, grade, breakdown


# ---------------------------------------------------------------------------
# Optional OSV vulnerability check (online, explicit opt-in only)
# ---------------------------------------------------------------------------

OSV_ECOSYSTEMS = {
    "PyPI": "PyPI",
    "npm": "npm",
    "crates.io": "crates.io",
    "Go": "Go",
    "Packagist": "Packagist",
    "RubyGems": "RubyGems",
    "Maven": "Maven",
}


def osv_check(dependencies, opener=None, timeout=15):
    """Query OSV querybatch for deps with a resolved version.

    Never fabricates results: on any network/parse failure the status
    is "error" with the reason, and no vulnerability data is claimed.
    """
    if opener is None:
        opener = urllib.request.urlopen
    queries = []
    seen = set()
    for dep in dependencies:
        ecosystem = OSV_ECOSYSTEMS.get(dep.ecosystem)
        if not ecosystem or not dep.version:
            continue
        marker = (ecosystem, dep.name, dep.version)
        if marker in seen:
            continue
        seen.add(marker)
        queries.append({"package": {"name": dep.name,
                                     "ecosystem": ecosystem},
                        "version": dep.version})
    if not queries:
        return {"enabled": True, "status": "no_versioned_dependencies",
                "queried": 0, "vulnerable_packages": 0, "findings": [],
                "detail": "No dependencies with a resolved version to "
                          "query. Pin versions or add a lockfile first."}
    findings = []
    try:
        for start in range(0, len(queries), 1000):
            chunk = queries[start:start + 1000]
            body = json.dumps({"queries": chunk}).encode("utf-8")
            request = urllib.request.Request(
                OSV_QUERYBATCH_URL, data=body, method="POST",
                headers={"Content-Type": "application/json",
                         "User-Agent": "%s/%s" % (TOOL_NAME, VERSION)})
            with opener(request, timeout=timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
            results = payload.get("results") or []
            for query, result in zip(chunk, results):
                vulns = (result or {}).get("vulns") or []
                if vulns:
                    findings.append({
                        "package": query["package"]["name"],
                        "ecosystem": query["package"]["ecosystem"],
                        "version": query["version"],
                        "vulnerability_ids": [v.get("id") for v in vulns
                                              if v.get("id")],
                    })
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"enabled": True, "status": "error", "queried": len(queries),
                "vulnerable_packages": 0, "findings": [],
                "detail": "OSV request failed: %s. No vulnerability "
                          "conclusion can be drawn from this run." % exc}
    return {"enabled": True, "status": "ok", "queried": len(queries),
            "vulnerable_packages": len(findings), "findings": findings,
            "detail": "OSV queried for %d package version(s)."
                      % len(queries)}


# ---------------------------------------------------------------------------
# SBOM generation (CycloneDX + SPDX)
# ---------------------------------------------------------------------------

PURL_TYPES = {
    "PyPI": "pypi",
    "npm": "npm",
    "crates.io": "cargo",
    "Go": "golang",
    "Packagist": "composer",
    "RubyGems": "gem",
    "Maven": "maven",
}


def package_url(dep):
    purl_type = PURL_TYPES.get(dep.ecosystem, "generic")
    name = dep.name
    if dep.ecosystem == "Maven" and ":" in name:
        group, artifact = name.split(":", 1)
        path = "%s/%s" % (urllib.parse.quote(group, safe=""),
                          urllib.parse.quote(artifact, safe=""))
    elif dep.ecosystem == "npm" and name.startswith("@"):
        scope, _, rest = name.partition("/")
        path = "%s/%s" % (urllib.parse.quote(scope, safe=""),
                          urllib.parse.quote(rest, safe=""))
    elif dep.ecosystem in ("Go", "Packagist"):
        path = "/".join(urllib.parse.quote(part, safe="")
                        for part in name.split("/"))
    else:
        path = urllib.parse.quote(normalize_name(dep.ecosystem, name),
                                  safe="")
    purl = "pkg:%s/%s" % (purl_type, path)
    if dep.version:
        purl += "@" + urllib.parse.quote(str(dep.version), safe="")
    return purl


def _unique_components(dependencies):
    seen = {}
    for dep in dependencies:
        marker = (dep.ecosystem, normalize_name(dep.ecosystem, dep.name),
                  dep.version or dep.spec)
        if marker not in seen:
            seen[marker] = dep
    return [seen[key] for key in sorted(seen, key=lambda k: (k[0], k[1]))]


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cyclonedx_sbom(scan, project_name=None):
    root_name = project_name or Path(scan["root"]).resolve().name \
        or "project"
    components = []
    for dep in _unique_components(scan["dependencies"]):
        component = {
            "type": "library",
            "name": dep.name,
            "purl": package_url(dep),
            "properties": [
                {"name": "sbom-tracker:ecosystem", "value": dep.ecosystem},
                {"name": "sbom-tracker:source-manifest",
                 "value": dep.source},
                {"name": "sbom-tracker:pinned",
                 "value": "true" if dep.pinned else "false"},
            ],
        }
        if dep.version:
            component["version"] = dep.version
        if dep.license:
            component["licenses"] = [{"license": {"name": dep.license}}]
        components.append(component)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:%s" % uuid.uuid4(),
        "version": 1,
        "metadata": {
            "timestamp": _now_iso(),
            "tools": [{"vendor": DEVELOPER, "name": TOOL_NAME,
                       "version": VERSION}],
            "component": {"type": "application", "name": root_name},
        },
        "components": components,
    }


def spdx_sbom(scan, project_name=None):
    root_name = project_name or Path(scan["root"]).resolve().name \
        or "project"
    packages = []
    describes = []
    for index, dep in enumerate(_unique_components(scan["dependencies"]), 1):
        safe = re.sub(r"[^A-Za-z0-9.-]+", "-", dep.name).strip("-") or "pkg"
        spdx_id = "SPDXRef-Package-%d-%s" % (index, safe)
        package = {
            "name": dep.name,
            "SPDXID": spdx_id,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": dep.license or "NOASSERTION",
            "licenseDeclared": dep.license or "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": package_url(dep),
            }],
            "comment": "Ecosystem: %s; source manifest: %s; pinned: %s"
                       % (dep.ecosystem, dep.source,
                          "yes" if dep.pinned else "no"),
        }
        if dep.version:
            package["versionInfo"] = dep.version
        packages.append(package)
        describes.append(spdx_id)
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "%s-sbom" % root_name,
        "documentNamespace": "https://sbom-tracker.local/spdxdocs/%s-%s"
                             % (root_name, uuid.uuid4()),
        "creationInfo": {
            "created": _now_iso(),
            "creators": ["Tool: %s-%s" % (TOOL_NAME, VERSION)],
        },
        "packages": packages,
        "documentDescribes": describes,
    }


# ---------------------------------------------------------------------------
# Result assembly + reports
# ---------------------------------------------------------------------------


def build_result(root, use_osv=False, osv_opener=None):
    scan = scan_project(root)
    checks = analyze(scan)
    if use_osv:
        osv_result = osv_check(scan["dependencies"], opener=osv_opener)
    else:
        osv_result = {"enabled": False, "status": "not_checked",
                      "queried": 0, "vulnerable_packages": 0,
                      "findings": [],
                      "detail": "Offline default. Re-run with --osv to "
                                "query the OSV database."}
    score, grade, breakdown = risk_score(checks, osv_result)
    result = {
        "tool": TOOL_NAME,
        "version": VERSION,
        "developer": DEVELOPER,
        "scanned_at": _now_iso(),
        "path": str(Path(root).resolve()),
        "manifests": scan["manifests"],
        "dependencies": [asdict(d) for d in scan["dependencies"]],
        "checks": checks,
        "osv": osv_result,
        "risk": {"score": score, "grade": grade, "breakdown": breakdown,
                 "note": "0-100, higher means riskier."},
        "limits": LIMITS_TEXT,
    }
    return result, scan


def markdown_report(result):
    checks = result["checks"]
    risk = result["risk"]
    lines = []
    lines.append("# %s v%s - Supply Chain Report" % (TOOL_NAME, VERSION))
    lines.append("")
    lines.append("- Developer: %s" % DEVELOPER)
    lines.append("- Scanned path: `%s`" % result["path"])
    lines.append("- Scanned at (UTC): %s" % result["scanned_at"])
    lines.append("- Risk score: **%d/100 (%s)** - higher means riskier"
                 % (risk["score"], risk["grade"]))
    lines.append("")
    lines.append("## Manifests found (%d)" % len(result["manifests"]))
    lines.append("")
    if result["manifests"]:
        lines.append("| Manifest | Type | Dependencies |")
        lines.append("| --- | --- | --- |")
        for manifest in result["manifests"]:
            lines.append("| `%s` | %s | %d |"
                         % (manifest["path"], manifest["type"],
                            manifest["dependencies"]))
    else:
        lines.append("No supported dependency manifests were found.")
    lines.append("")
    lines.append("## Risk breakdown")
    lines.append("")
    lines.append("| Check | Points | Detail |")
    lines.append("| --- | --- | --- |")
    for item in risk["breakdown"]:
        lines.append("| %s | %d/%d | %s |"
                     % (item["check"], item["points"], item["max"],
                        item["detail"].replace("|", "/")))
    lines.append("")
    lines.append("## Unpinned / range versions (%d)"
                 % checks["unpinned_count"])
    lines.append("")
    if checks["unpinned"]:
        lines.append("| Package | Ecosystem | Spec | Source |")
        lines.append("| --- | --- | --- | --- |")
        for dep in checks["unpinned"]:
            lines.append("| %s | %s | `%s` | `%s` |"
                         % (dep["name"], dep["ecosystem"],
                            dep["spec"] or "(none)", dep["source"]))
    else:
        lines.append("None. Every declared dependency is pinned.")
    lines.append("")
    lines.append("## Missing lockfiles (%d)"
                 % len(checks["missing_lockfiles"]))
    lines.append("")
    for finding in checks["missing_lockfiles"]:
        lines.append("- %s" % finding["detail"])
    if not checks["missing_lockfiles"]:
        lines.append("None.")
    lines.append("")
    lines.append("## Typosquat-like names - POTENTIAL (%d)"
                 % len(checks["typosquat_potential"]))
    lines.append("")
    lines.append("Heuristic only. Verify each name manually before "
                 "trusting or removing it.")
    lines.append("")
    for finding in checks["typosquat_potential"]:
        lines.append("- `%s` (%s) looks like `%s` - %s (source: `%s`)"
                     % (finding["package"], finding["ecosystem"],
                        finding["similar_to"], finding["reason"],
                        finding["source"]))
    if not checks["typosquat_potential"]:
        lines.append("None detected.")
    lines.append("")
    lines.append("## Duplicate / conflicting versions (%d)"
                 % len(checks["duplicate_or_conflicting"]))
    lines.append("")
    for finding in checks["duplicate_or_conflicting"]:
        lines.append("- `%s` (%s): %s Versions: %s. Sources: %s."
                     % (finding["package"], finding["ecosystem"],
                        finding["detail"],
                        ", ".join(finding["versions"]) or "n/a",
                        ", ".join("`%s`" % s for s in finding["sources"])))
    if not checks["duplicate_or_conflicting"]:
        lines.append("None.")
    lines.append("")
    lines.append("## Licenses")
    lines.append("")
    lines.append("| License | Packages |")
    lines.append("| --- | --- |")
    for license_name, count in checks["license_summary"].items():
        lines.append("| %s | %d |" % (license_name, count))
    lines.append("")
    lines.append("## OSV vulnerability check")
    lines.append("")
    osv = result["osv"]
    lines.append("- Status: %s" % osv["status"])
    lines.append("- %s" % osv["detail"])
    for finding in osv["findings"]:
        lines.append("- `%s` %s (%s): %s"
                     % (finding["package"], finding["version"],
                        finding["ecosystem"],
                        ", ".join(finding["vulnerability_ids"])))
    lines.append("")
    lines.append("## Dependencies (%d)" % len(result["dependencies"]))
    lines.append("")
    lines.append("| Package | Ecosystem | Version | Spec | Pinned | "
                 "License | Source |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for dep in result["dependencies"]:
        lines.append("| %s | %s | %s | `%s` | %s | %s | `%s` |"
                     % (dep["name"], dep["ecosystem"],
                        dep["version"] or "-", dep["spec"] or "-",
                        "yes" if dep["pinned"] else "no",
                        dep["license"] or "UNKNOWN", dep["source"]))
    lines.append("")
    lines.append("## Honest limits")
    lines.append("")
    lines.append(LIMITS_TEXT)
    lines.append("")
    lines.append("Generated by %s v%s - Developer: %s (%s)"
                 % (TOOL_NAME, VERSION, DEVELOPER, GITHUB))
    lines.append("")
    return "\n".join(lines)


def print_summary(result):
    checks = result["checks"]
    risk = result["risk"]
    inner = BOX_WIDTH - 2
    print(red("+" + "-" * inner + "+"))
    print(_box_line(" " + cyan("SCAN SUMMARY".ljust(20))
                    + yellow("Risk %d/100" % risk["score"])))
    print(_box_line(" " + cyan("Grade".ljust(20)) + yellow(risk["grade"])))
    print(red("+" + "-" * inner + "+"))
    rows = [
        ("Manifests", str(len(result["manifests"]))),
        ("Dependencies", str(checks["total_dependencies"])),
        ("Unpinned", str(checks["unpinned_count"])),
        ("Missing lockfiles", str(len(checks["missing_lockfiles"]))),
        ("Typosquat POTENTIAL", str(len(checks["typosquat_potential"]))),
        ("Conflicting versions",
         str(len(checks["duplicate_or_conflicting"]))),
        ("Unknown licenses", str(checks["unknown_license_count"])),
        ("OSV status", result["osv"]["status"]),
    ]
    for label, value in rows:
        print(_box_line(" " + cyan(label.ljust(22)) + yellow(value)))
    print(red("+" + "-" * inner + "+"))
    if not result["manifests"]:
        print(yellow("[!] No supported manifests found in that folder."))
    for finding in checks["typosquat_potential"]:
        print(red("[!] POTENTIAL typosquat: %s (%s) looks like %s"
                  % (finding["package"], finding["ecosystem"],
                     finding["similar_to"])))
    for finding in checks["missing_lockfiles"]:
        print(yellow("[!] Missing lockfile: %s" % finding["detail"]))
    for dep in checks["unpinned"][:15]:
        print(yellow("[!] Unpinned: %s (%s) spec '%s' in %s"
                      % (dep["name"], dep["ecosystem"],
                         dep["spec"] or "(none)", dep["source"])))
    if checks["unpinned_count"] > 15:
        print(yellow("[!] ...and %d more unpinned dependencies."
                      % (checks["unpinned_count"] - 15)))
    for finding in result["osv"]["findings"]:
        print(red("[!] OSV: %s %s has known vulnerabilities: %s"
                  % (finding["package"], finding["version"],
                     ", ".join(finding["vulnerability_ids"]))))
    if result["osv"]["status"] == "error":
        print(yellow("[!] %s" % result["osv"]["detail"]))
    print(cyan("[i] " + LIMITS_TEXT))


def _write_output(text, output_path):
    if output_path:
        Path(output_path).write_text(text, encoding="utf-8")
        print(green("[+] Written to %s" % output_path))
    else:
        print(text)


def _prompt_path(default="."):
    try:
        answer = input(cyan("Project folder path [%s]: " % default)).strip()
    except EOFError:
        return None
    return answer or default


def _confirm(prompt):
    try:
        answer = input(cyan(prompt + " [y/N]: ")).strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")


def interactive_menu():
    print_header()
    last_result = None
    last_scan = None
    last_path = "."
    while True:
        print_menu()
        try:
            choice = input(cyan("Select option: ")).strip()
        except EOFError:
            print()
            break
        choice = choice.zfill(2) if choice.isdigit() else choice
        if choice == "00":
            print(green("[+] Exiting %s. Stay safe." % TOOL_NAME))
            break
        elif choice in ("01", "02"):
            path = _prompt_path(last_path)
            if path is None:
                break
            if not Path(path).is_dir():
                print(red("[!] Folder not found: %s" % path))
                continue
            use_osv = False
            if choice == "02":
                print(yellow("[!] OSV check sends package names and "
                             "versions to api.osv.dev."))
                use_osv = _confirm("Continue with the online OSV check?")
                if not use_osv:
                    print(yellow("[i] OSV skipped. Running offline scan."))
            last_path = path
            last_result, last_scan = build_result(path, use_osv=use_osv)
            print_summary(last_result)
        elif choice in ("03", "04", "05"):
            if last_result is None:
                path = _prompt_path(last_path)
                if path is None:
                    break
                if not Path(path).is_dir():
                    print(red("[!] Folder not found: %s" % path))
                    continue
                last_path = path
                last_result, last_scan = build_result(path)
            if choice == "03":
                out = "sbom-cyclonedx.json"
                Path(out).write_text(
                    json.dumps(cyclonedx_sbom(last_scan), indent=2),
                    encoding="utf-8")
                print(green("[+] CycloneDX SBOM written to %s" % out))
            elif choice == "04":
                out = "sbom-spdx.json"
                Path(out).write_text(
                    json.dumps(spdx_sbom(last_scan), indent=2),
                    encoding="utf-8")
                print(green("[+] SPDX SBOM written to %s" % out))
            else:
                Path("sbom-report.json").write_text(
                    json.dumps(last_result, indent=2), encoding="utf-8")
                Path("sbom-report.md").write_text(
                    markdown_report(last_result), encoding="utf-8")
                print(green("[+] Reports written to sbom-report.json "
                            "and sbom-report.md"))
        elif choice == "06":
            if last_result is None:
                print(yellow("[i] No scan yet. Run option 01 first."))
            else:
                print_summary(last_result)
        elif choice == "07":
            print(cyan("%s v%s - Supply Chain Checker"
                       % (TOOL_NAME, VERSION)))
            print(cyan("Developer: %s" % DEVELOPER))
            print(cyan("GitHub   : %s" % GITHUB))
            print(cyan("Telegram : %s" % TELEGRAM))
            print(yellow("[i] " + LIMITS_TEXT))
            print(cyan("[i] OSV vulnerability checks are OFF by default "
                       "and only run when you choose option 02 or pass "
                       "--osv."))
        else:
            print(red("[!] Invalid option. Choose 01-07 or 00."))


def build_parser():
    parser = argparse.ArgumentParser(
        prog="sbom_tracker.py",
        description="%s v%s - Supply Chain Checker. Developer: %s. "
                    "Scans dependency manifests, generates CycloneDX / "
                    "SPDX SBOMs, and checks supply-chain hygiene."
                    % (TOOL_NAME, VERSION, DEVELOPER))
    parser.add_argument("path", nargs="?", default=None,
                        help="project folder to scan (omit for the "
                             "interactive menu)")
    parser.add_argument("--format", dest="format", default="summary",
                        choices=["summary", "json", "markdown",
                                 "cyclonedx", "spdx"],
                        help="output format (default: summary)")
    parser.add_argument("--output", dest="output", default=None,
                        help="write output to this file instead of stdout")
    parser.add_argument("--osv", action="store_true",
                        help="enable the online OSV vulnerability check "
                             "(sends package names/versions to "
                             "api.osv.dev; off by default)")
    parser.add_argument("--version", action="version",
                        version="%s v%s" % (TOOL_NAME, VERSION))
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.path is None:
        if sys.stdin.isatty():
            interactive_menu()
            return 0
        parser.print_help()
        return 0
    if not Path(args.path).is_dir():
        print(red("[!] Folder not found: %s" % args.path), file=sys.stderr)
        return 2
    result, scan = build_result(args.path, use_osv=args.osv)
    if args.format == "summary":
        if args.output:
            Path(args.output).write_text(markdown_report(result),
                                         encoding="utf-8")
            print(green("[+] Markdown report written to %s" % args.output))
        print_summary(result)
    elif args.format == "json":
        _write_output(json.dumps(result, indent=2), args.output)
    elif args.format == "markdown":
        _write_output(markdown_report(result), args.output)
    elif args.format == "cyclonedx":
        _write_output(json.dumps(cyclonedx_sbom(scan), indent=2),
                      args.output)
    elif args.format == "spdx":
        _write_output(json.dumps(spdx_sbom(scan), indent=2), args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
