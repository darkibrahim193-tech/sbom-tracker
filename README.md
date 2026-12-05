![SBOM-TRACKER banner](banner.jpg)

<p align="center"><img src="logo.jpg" alt="BLACK ZER0 logo" width="180"></p>

# SBOM-TRACKER v3.0.2

**Supply Chain Checker** — scan a project folder, generate an SBOM
(Software Bill of Materials), and check supply-chain hygiene before
unpinned versions, missing lockfiles, or typosquat-like package names
bite you.

- **Version:** v3.0.2
- **Developer:** BLACK ZER0
- **Repository:** https://github.com/darkibrahim193-tech/sbom-tracker
- **Website:** https://darkibrahim193-tech.github.io/
- **Developer GitHub:** https://github.com/BLACK-ZER-0
- **Telegram:** @I_am_Black_zEro
- **Licence:** MIT (see `LICENSE`)

## Demo

![SBOM-TRACKER menu](demo.png)

## What it does

- Recursively scans a project folder (skipping `.git`, `node_modules`,
  `venv`, `__pycache__`, and similar) and parses dependency manifests:
  - Python: `requirements.txt`, `Pipfile`, `Pipfile.lock`,
    `pyproject.toml`, `poetry.lock`
  - Node.js: `package.json`, `package-lock.json`
  - Go: `go.mod`
  - Rust: `Cargo.toml`, `Cargo.lock`
  - PHP: `composer.json`, `composer.lock`
  - Ruby: `Gemfile`, `Gemfile.lock`
  - Java: `pom.xml`
- Extracts package name, version/spec, ecosystem, source manifest,
  license (where the manifest or lockfile provides it), and whether the
  version is pinned to an exact release.
- Generates an SBOM in **CycloneDX JSON** and **SPDX JSON** formats,
  with package URLs (purls) for every component.
- Supply-chain checks:
  - Unpinned / range versions that can drift between installs
  - Missing lockfiles next to manifests that should have one
  - Typosquat-like package names (edit-distance heuristic against a
    built-in popular-package list, always labelled **POTENTIAL**)
  - License summary with an unknown-license count
  - Duplicate / conflicting versions of the same package
- Optional online vulnerability check via the
  [OSV API](https://api.osv.dev) — **off by default**, only runs when
  you pass `--osv` or confirm it in the menu. If the network fails, the
  tool says so plainly and draws no conclusion.
- A **0–100 risk score** (higher = riskier) with a per-check breakdown.
- Exports **JSON** and **Markdown** reports.
- Interactive ISF-style menu (red box borders, cyan labels, yellow
  numbers) sized for a narrow phone terminal, plus a full CLI.
- **Standard library only** — no pip installs needed. Runs on Kali
  Linux, Kali NetHunter, Arch Linux, and Termux (Python 3.9+; TOML
  manifests use `tomllib` on Python 3.11+ with a built-in fallback
  parser on older versions).

## Install

```bash
git clone https://github.com/darkibrahim193-tech/sbom-tracker.git
```

```bash
cd sbom-tracker
```

No dependencies to install — Python 3 standard library only.

## Usage

Interactive menu:

```bash
python3 sbom_tracker.py
```

Scan a project folder (offline):

```bash
python3 sbom_tracker.py /path/to/project
```

Scan with the online OSV vulnerability check:

```bash
python3 sbom_tracker.py /path/to/project --osv
```

Generate a CycloneDX SBOM:

```bash
python3 sbom_tracker.py /path/to/project --format cyclonedx --output sbom-cyclonedx.json
```

Generate an SPDX SBOM:

```bash
python3 sbom_tracker.py /path/to/project --format spdx --output sbom-spdx.json
```

Export a Markdown report:

```bash
python3 sbom_tracker.py /path/to/project --format markdown --output report.md
```

Export a JSON report:

```bash
python3 sbom_tracker.py /path/to/project --format json --output report.json
```

Show version / help:

```bash
python3 sbom_tracker.py --version
```

```bash
python3 sbom_tracker.py --help
```

### Menu options

| Option | Action |
| --- | --- |
| 01 | Scan Project Folder (offline) |
| 02 | Scan + OSV Vuln Check (online, asks for confirmation first) |
| 03 | Generate CycloneDX SBOM (`sbom-cyclonedx.json`) |
| 04 | Generate SPDX SBOM (`sbom-spdx.json`) |
| 05 | Export JSON + Markdown Report |
| 06 | View Last Scan Summary |
| 07 | About / Honest Limits |
| 00 | Exit |

## Risk score

The score runs 0–100, higher meaning riskier, and is built from:
unpinned versions (up to 25), missing lockfiles (up to 15),
typosquat-like names (up to 30), conflicting versions (up to 20),
unknown licenses (up to 10), and — only when `--osv` is enabled —
known OSV vulnerabilities (up to 30). Every report shows the full
breakdown so you can see exactly where the points came from.

## Honest limits

SBOM-TRACKER is a manifest-based static check. It reads dependency
manifests and lockfiles; it does not inspect package code, verify
signatures or provenance, resolve transitive dependencies beyond what
lockfiles already list, or prove any dependency is safe. Typosquat
findings are a heuristic and are labelled POTENTIAL — verify each one
manually. License data only appears where a manifest or lockfile
carries it, so "unknown license" usually means "not recorded", not
"unlicensed". A clean report is not a guarantee of safety.

## Tests

```bash
python3 -m unittest discover -s tests
```

The suite covers every manifest parser, pinned detection, the
typosquat heuristic, CycloneDX/SPDX generation, risk scoring, report
export, the CLI, and the menu. OSV network access is mocked in tests.

## Disclaimer

This tool is strictly for educational purposes and authorized
security testing of projects you own or have permission to assess.
The developer is not responsible for any misuse.

## Licence

MIT — free to use, copy, modify, and share. See `LICENSE`.

---

**SBOM-TRACKER v3.0.2** · Developer: **BLACK ZER0** ·
Repository: https://github.com/darkibrahim193-tech/sbom-tracker ·
Website: https://darkibrahim193-tech.github.io/ ·
Developer GitHub: https://github.com/BLACK-ZER-0 · Telegram: @I_am_Black_zEro
