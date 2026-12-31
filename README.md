<h1 align="center">🦉 OEnvScan</h1>

<p align="center"><b>.env / Environment Secret &amp; Misconfig Scanner</b><br/>
Secrets · Tokens · Git Exposure · Permissions · History · Drift · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OEnvScan/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Scan only files, environments and repositories you own
> or have explicit permission to review. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OEnvScan is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OEnvScan is an offline secret- and misconfiguration scanner for `.env` and related
configuration files, written in Go. It walks a project for `.env`, `.npmrc`,
`.pypirc`, `.netrc`, `.git-credentials`, `*.tfvars`, `appsettings*.json`,
`docker-compose.yml`, `~/.aws/credentials` and more; detects hard-coded secrets,
tokens and credentials (by signature **and** by entropy); and flags risky
configuration, world-readable permissions, secrets committed to git, template
drift between `.env` and `.env.example`, and secrets that still live in git
**history**. It can scan the current environment and other processes' `/proc`
environs too, masks secret values by default, suppresses accepted findings with a
baseline, and — only when you ask — applies safe fixes. Reports export as `txt`,
Markdown, JSON, CSV or SARIF, and findings are graded A+ to F.

---

## 💭 Why I built this

A leaked `.env` is one of the most common ways a project gets owned, and the secret
is usually hiding in plain sight — committed by accident, left world-readable, or
sitting in an old commit long after it was "removed". I wanted one offline tool that
checks all of it at once: the files, the permissions, what git is tracking, what the
history still holds, and whether the real `.env` has drifted from its template — and
that masks the secrets by default so the report itself is safe to share. That is
OEnvScan.

— Khaled.s.Haddad

---

## ✨ Features

- **Secret detection** — signature rules for common providers plus a generic
  high-entropy rule, with placeholder / template / weak-value awareness to cut noise
- **Broad file coverage** — `.env`, `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`,
  `*.tfvars`, `appsettings*.json`, `docker-compose.yml`, `~/.aws/credentials` and more
- **Git exposure** — flags secrets that are tracked (not git-ignored) and can scan
  the whole commit history (`git log -p`), including secrets that were deleted
- **Permissions** — flags world-readable secret files
- **Template drift** — compares `.env` against `.env.example` for missing / extra keys
- **Environment & process scan** — this process's environment and readable
  `/proc/<pid>/environ`
- **Token assessment** — decodes and summarises JWTs and other tokens
- **Masked by default** — secret values are masked so reports are safe to share
- **Baselines & ignores** — accept findings via a baseline (it also tells what is
  gone since), `.oenvscanignore`, or
  inline `# oenvscan:ignore`
- **Safe fixes (opt-in)** — `--fix` can `chmod 600`, add to `.gitignore`, and write a
  sanitised `.env.example`; `--dry-run` shows the plan and changes nothing
- **Posture grading** A+ to F, reports as `txt`, `md`, `json`,
  `csv`, `sarif` or `html`
- Standard library only — no third-party modules, a single static binary

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)
- Optional: `git` on `PATH` for tracked/ignored state and `--git-history`

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OEnvScan` from the
[v2.0.0 release](https://github.com/owlsecx/OEnvScan/releases/tag/v2.0.0):

```bash
chmod +x OEnvScan
./OEnvScan
```

**From source:**

```bash
git clone https://github.com/owlsecx/OEnvScan.git
cd OEnvScan
go build -o OEnvScan .
./OEnvScan
# or install it into your Go bin directory:
go install github.com/owlsecx/OEnvScan@latest
```

---

## 🚀 Usage

Run `OEnvScan` with no arguments for the interactive menu, or give it paths. By
default it only reads; it changes files only with `--fix`:

```bash
# scan a project directory
OEnvScan ./myproject

# scan a single file and write a SARIF report for CI
OEnvScan .env --format sarif --output env.sarif

# also scan the whole git history for secrets that were "removed"
OEnvScan ./repo --git-history

# compare a report against an accepted baseline
OEnvScan ./repo --baseline accepted.json

# show what --fix would change, without changing anything
OEnvScan ./repo --fix --dry-run

# scan this process's environment
OEnvScan --env

# see it work on a synthetic demo project
OEnvScan --demo

# one self-contained page; what the baseline accepts stays listed
OEnvScan ./repo --baseline accepted.json --output report.html
```

Run `OEnvScan --help` for every flag. Exit codes: `0` clean, `1` error or nothing recognised,
`3` HIGH/CRITICAL findings present.

---

## 🗂️ Project layout

```
main.go        command-line entry point, flag handling and usage
ui.go          terminal colours, banner, prompts, tables and ANSI helpers
report.go      finding model, A+..F grading and txt/md/json/csv/sarif export
rules.go       detection rule catalogue and signatures
secrets.go     secret classification, entropy, masking and fingerprints
parse.go       .env / config key-value parsing and file-kind detection
git.go         git tracked / ignored state lookup
scanner.go     the core scanner: files, trees, environment and processes
token.go       JWT / token assessment and entropy bars
suppress.go    baselines, ignore files and finding suppression
history.go     git-history (git log -p) secret scanning
fix.go         safe-fix planning and application
tui.go         interactive menu and screens
help.go        in-app help pages
selftest.go    synthetic demo project and detection self-tests
html.go        parts of the HTML page
report_html.go HTML report and output format
```

---

## 🔍 Transparency

OEnvScan is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It never contacts the network; it reads the files, environment and processes you
point it at, and only the optional `git` lookups shell out locally. It changes files
only when you pass `--fix` (and `--dry-run` shows the plan first), and it masks secret
values by default. Verify it yourself — read `secrets.go` and `scanner.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OEnvScan/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
