<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/bamir/leaktrail/main/docs/images/banner-dark.svg">
    <img src="https://raw.githubusercontent.com/bamir/leaktrail/main/docs/images/banner-light.svg" alt="LeakTrail" width="720">
  </picture>
</h1>

<p align="center">
  Find secrets and security weaknesses buried in your git history, and learn how to fix them.
</p>

<p align="center">
  <a href="https://github.com/bamir/leaktrail/actions/workflows/tests.yml"><img src="https://github.com/bamir/leaktrail/actions/workflows/tests.yml/badge.svg?branch=main" alt="Test results"></a>
  <img src="https://img.shields.io/badge/status-beta-ad4300" alt="Status: beta">
  <img src="https://img.shields.io/badge/python-3.11%20or%20later-0b57c2" alt="Python 3.11 or later">
  <img src="https://img.shields.io/badge/runtime%20dependencies-none-1a7f37" alt="Runtime dependencies: none">
  <a href="https://github.com/bamir/leaktrail/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-1a7f37" alt="License: MIT"></a>
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#supported-languages">Languages</a> ·
  <a href="#install">Install</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#things-to-know">Things to know</a> ·
  <a href="#documentation">Documentation</a>
</p>

> [!WARNING]
> **Status: beta.** The features below work, but LeakTrail misses secrets. In our [benchmark](https://github.com/bamir/leaktrail/blob/main/docs/BENCHMARK.md) on labelled files from real projects, it found about a third of them, and it also reports some harmless values. Use it as one check among several, not as your only protection. Most scans take seconds or minutes, but a very large history can take more than an hour.

## Why

Deleting a password or API key from your code does not delete it from git. Anyone with a copy of the repository can still recover it from an old commit.

LeakTrail finds those secrets and shows where each one came from. It also explains what to do next.

## Features

| Feature | Status |
|---|---|
| Scan every branch and tag for API keys, tokens, private keys and likely passwords | ✅&nbsp;Works |
| Find known patterns of malicious code, such as web shells, disguised code and crypto miners, in the whole history and on every branch | ✅&nbsp;Works, newer&nbsp;than&nbsp;0.9.0b1 |
| Mask secrets in all output | ✅&nbsp;Works |
| Show who added each secret, when, and whether it is still in the current code | ✅&nbsp;Works |
| JSON output | ✅&nbsp;Works |
| HTML report with filters | ✅&nbsp;Works |
| Fix steps for each type of secret | ✅&nbsp;Works |
| Check the current code for risky patterns, such as SQL built from user input, in PHP, Python, JavaScript, TypeScript, React, Java, C# and Go | ✅&nbsp;Works |
| Check the current settings of GitHub Actions, Docker, Kubernetes, Terraform and web servers for risky choices | ✅&nbsp;Works, newer&nbsp;than&nbsp;0.9.0b1 |
| Check code in other languages | 🔜&nbsp;Planned |
| Check dependencies, and WordPress plugins and themes, for known weaknesses (optional, uses the internet) | ✅&nbsp;Works |
| Block new secrets before they are committed | ✅&nbsp;Works |
| Fail an automatic check when something is found, and leave out known findings | ✅&nbsp;Works |

See the [roadmap](https://github.com/bamir/leaktrail/blob/main/docs/ROADMAP.md) for the build order.

## Supported languages

**Secrets are found in any language.** LeakTrail searches every text file, whatever it is written in, including settings files and documentation.

**Risky code is checked in these languages:**

| Language | Files | Frameworks it knows, among others |
|---|---|---|
| PHP | `.php`, `.phtml`, `.inc` | WordPress |
| Python | `.py`, `.pyw` | Flask, Django, FastAPI |
| JavaScript and TypeScript | `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts` | React, Next.js, Express, NestJS |
| Java | `.java` | Spring |
| C# | `.cs` | ASP.NET Core, Entity Framework |
| Go | `.go` | Gin, Echo |

**Risky settings are checked in these files:**

| Kind | Files | Finds, among others |
|---|---|---|
| GitHub Actions | `.github/workflows/*.yml`, `action.yml` | Text or code of strangers that runs with your secrets, actions that can change without notice |
| Docker | `Dockerfile`, Compose files | Containers with full access to the server, open database ports, well-known passwords |
| Kubernetes | `.yml`, `.yaml` | Containers with full access, accounts that can do everything |
| Terraform | `.tf` | Ports, files and databases open to the whole internet |
| Web servers and settings | nginx and Apache settings, `php.ini`, `web.config`, `.env` | Debug mode, lists of files, old encryption |
| Pages and scripts | `.html`, `.sh` | Scripts from other sites without a check, unsafe downloads |

See [all the rules](https://github.com/bamir/leaktrail/blob/main/docs/RULES.md#risky-settings).

**Malicious code** is looked for in those languages, and also in shell and PowerShell scripts, build files, settings, and the install steps of npm, Composer and Python packages.

**Dependencies** can also be checked for Rust and Ruby. See [which files are read](https://github.com/bamir/leaktrail/blob/main/docs/ARCHITECTURE.md#dependencies).

## How it works

```mermaid
flowchart TB
    A[("Git history")] --> B["Read each unique file version once"]
    B --> C["Look for secrets<br>and malicious code"]
    C --> D["Find who added each one,<br>when, and if it is still there"]
    P["Current code"] --> Q["Look for<br>risky patterns"]
    P -. "only if you ask" .-> V["Look up dependencies<br>at osv.dev"]
    V --> R
    D --> R["Report<br>text, HTML or JSON,<br>secrets masked"]
    Q --> R
    classDef source fill:#0b57c2,stroke:#0b57c2,color:#ffffff
    classDef report fill:#1a7f37,stroke:#1a7f37,color:#ffffff
    class A,P source
    class R report
```

## Principles

| Principle | What it means |
|---|---|
| 🏠 **Local first** | Your code stays on your computer. Only the optional dependency check uses the internet, and it sends just names and versions. |
| 🙈 **Never expose a secret again** | Output is masked, and raw values are never saved. |
| 📦 **Self-contained** | LeakTrail has its own detection engine and does not need another scanner installed. |
| 🔧 **Fixes, not just alerts** | Every finding should come with a clear next step. |

## Install

LeakTrail needs Python 3.11 or later, and git. It runs on Windows, Mac and Linux.

```bash
pip install leaktrail
```

To work on LeakTrail itself, see [contributing](https://github.com/bamir/leaktrail/blob/main/CONTRIBUTING.md).

## Usage

### Scan a repository

Scan the full history of a repository on your computer:

```bash
leaktrail scan path/to/repository
```

Each finding shows the type of secret, a masked value, whether it is still in the code, who added it first, and where it was found:

```
CRITICAL  GitHub token  ghp_********  STILL IN THE CODE
  added by Ana <ana@example.com> on 2026-01-02 10:00 in commit 8d41c07be2
  config/settings.py:12 (file version 3f2a9c81d0, and 2 other versions)
  rule: github-token, confidence: high
```

To see that version of the file, run `git show 3f2a9c81d0` in the repository.

> [!CAUTION]
> **That command prints the real secret.**

### Malicious code

> [!NOTE]
> This is newer than version 0.9.0b1. Until the next release, install LeakTrail from this repository to use it: `pip install git+https://github.com/bamir/leaktrail`.

LeakTrail also looks for code that someone may have planted, in every file version of the history. These findings come first:

```
CRITICAL  Runs what a visitor sends  STILL ON ANOTHER BRANCH
  A visitor can send a command in a request, and this line runs it. Web shells and backdoors work this way.
  added by Ana <ana@example.com> on 2026-01-02 10:00 in commit 8d41c07be2
  uploads/cache.php:3 (file version 3f2a9c81d0)
  in the last commit of: old-shop, origin/old-shop
  rule: mal-web-shell, confidence: high
```

It knows web shells and backdoors, disguised code that is decoded and run, code that is downloaded and run, install steps that do this, code that sends passwords or keys away, and crypto miners. See [the full list](https://github.com/bamir/leaktrail/blob/main/docs/RULES.md#malicious-code).

> [!IMPORTANT]
> Only known tricks are found, so this does not replace an antivirus program. Do not run the code to find out what it does.

### Risky code

Risky code and settings in the last commit are listed after the secrets:

```
CRITICAL  SQL built from user input
  src/search.php:27
  A visitor can change this database query, and could read, change or delete data.
  line last changed by Ana <ana@example.com> on 2026-01-02 10:00 in commit 8d41c07be2
  rule: php-sql-injection, confidence: high
  CWE-89, OWASP A05:2025 Injection
```

The last line has the names that other tools and audits use: the number in [CWE](https://cwe.mitre.org), a public list of weaknesses, and the group in the [OWASP Top 10 of 2025](https://owasp.org/Top10/2025/), if it is in one.

### Dependencies

LeakTrail can look up the packages your project uses in [OSV](https://osv.dev), a public database of known weaknesses:

```bash
leaktrail scan path/to/repository --check-dependencies
```

```
HIGH  Dependency with known weaknesses  lodash 4.17.15
  npm package, named in package-lock.json
  high GHSA-35jh-r3h4-6jhm: Command Injection in lodash (fixed in 4.17.21)
  high GHSA-p6mc-m468-83gw: Prototype Pollution in lodash (fixed in 4.17.19)
  update to 4.17.21 or later
```

It reads the dependency files of npm, Yarn, pnpm, Composer, pip, Poetry, uv, PDM, Pipenv, Go, Maven, Gradle, NuGet, Cargo and Bundler. In a WordPress site, it also looks up WordPress itself, its plugins and its themes. The details are in [the architecture](https://github.com/bamir/leaktrail/blob/main/docs/ARCHITECTURE.md#dependencies).

> [!IMPORTANT]
> This sends the names and versions of your dependencies to `osv.dev`, including the names of private packages. Nothing else is sent, and without this option LeakTrail does not use the internet.

### HTML report

For a report with steps to fix each finding, save it as a web page and open it in your browser:

```bash
leaktrail scan path/to/repository --format html --output leaktrail-report.html
```

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/bamir/leaktrail/main/docs/images/report-dark.png">
    <img src="https://raw.githubusercontent.com/bamir/leaktrail/main/docs/images/report-light.png" alt="Part of an HTML report: filters for type, severity, place and confidence, then a critical GitHub token finding with a masked value, who added it, where it was found and steps to fix it" width="720">
  </picture>
  <br>
  <sub>Part of a report on a made-up repository with fake secrets.</sub>
</p>

If there are more than 5 findings, the page starts with links to the most serious ones that are probably real.

The page is one file and loads nothing from the internet.

> [!IMPORTANT]
> The page hides the secrets, but shows author names, email addresses and file names, so think before sharing it.

### JSON output

For a machine-readable report, use `leaktrail scan --format json`. See the [JSON format](https://github.com/bamir/leaktrail/blob/main/docs/JSON.md).

### Stop secrets before they are committed

Run this once in each copy of a repository:

```bash
leaktrail install-hook path/to/repository
```

Git then checks the staged files before every commit, and stops the commit if it would add a secret. Secrets that the last commit already has in the changed files do not stop it. To check by hand, run `leaktrail staged`.

If the finding is a false alarm, commit with `git commit --no-verify`. To remove the hook, delete `.git/hooks/pre-commit`. An existing hook is never replaced: LeakTrail shows the line to add to it instead.

### Automatic checks

With `--fail-on`, the scan exits with code `1` if it finds something of that severity or higher, which makes a CI job fail:

```yaml
name: LeakTrail
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0   # the whole history
      - uses: actions/setup-python@v7
        with:
          python-version: "3.15"
      - run: pip install leaktrail
      - run: leaktrail scan --fail-on high
```

### Show only new findings

An existing project can have many findings. Save them in a baseline file, and later scans show only what is new:

```bash
leaktrail scan --write-baseline leaktrail-baseline.json
leaktrail scan --baseline leaktrail-baseline.json --fail-on high
```

> [!IMPORTANT]
> A secret in the baseline still has to be revoked. The file only stops LeakTrail from repeating it.

The file holds no secrets, so you can commit it. Check changes to it as carefully as code, because adding an entry hides a finding.

### Things to know

**Reading the results**

- **One finding per secret.** The same secret in several places is one finding. The text report shows up to 5 places, and JSON shows all of them.
- **`history only` does not mean safe.** Anyone with a copy of the repository can still read the secret, so revoke it.
- **"Still in the code"** looks at the last commit of the branch you are on, not at changes you have not committed.
- **The author is whoever the commit names.** Git does not check this, so do not treat it as proof.
- **`confidence: low`** marks likely passwords, not certain ones. Check them before acting.
- **Tests, documentation and examples rank lower.** Likely passwords, passwords in addresses, JSON Web Tokens, private keys and risky code get a lower severity if they are only there. Keys of a known service, such as a GitHub token, keep theirs, because real ones end up in tests too. Nothing is hidden, but `--fail-on high` no longer stops on the ones ranked below `high`.

**What a scan can miss**

- **Malicious code.** New or unusual tricks are missed, and so is code inside programs and other binary files. Finding nothing does not prove that a repository is clean.
- **Skipped files.** Binary files and files above 5 MB are skipped, and the summary says how many. Change the limit with `--max-file-size`.
- **Weaknesses in code.** The code checks follow a value only inside one function, so they miss some weaknesses. See [the known limits](https://github.com/bamir/leaktrail/blob/main/docs/ARCHITECTURE.md#risky-code). Finding nothing does not prove that the code is safe.
- **Settings outside the repository.** LeakTrail cannot see what is set on a server, in a cloud account or on GitHub itself.

- **Dependencies without an exact version.** They are not looked up, and a warning says how many there are. Commit a lock file to include them.

**Running the command**

- **`--output`** works with every format, and replaces the file if it exists.
- **Exit codes.** A scan that finishes exits with code `0`, even if it found something, unless `--fail-on` is used. Then it exits with `1` when it found something serious enough. Code `2` means it could not finish.

## Documentation

| Page | What it covers |
|---|---|
| [Architecture](https://github.com/bamir/leaktrail/blob/main/docs/ARCHITECTURE.md) | How the scanner works |
| [Roadmap](https://github.com/bamir/leaktrail/blob/main/docs/ROADMAP.md) | What gets built, and in what order |
| [Detection rules](https://github.com/bamir/leaktrail/blob/main/docs/RULES.md) | The rule format and how to add one |
| [JSON output](https://github.com/bamir/leaktrail/blob/main/docs/JSON.md) | The fields in the JSON report |
| [Benchmark](https://github.com/bamir/leaktrail/blob/main/docs/BENCHMARK.md) | How results compare with other scanners |
| [Contributing](https://github.com/bamir/leaktrail/blob/main/CONTRIBUTING.md) | How to work on LeakTrail |
| [Security policy](https://github.com/bamir/leaktrail/blob/main/SECURITY.md) | How to report a security problem |

## Responsible use

> [!IMPORTANT]
> Only scan repositories that you own or have permission to test. Never use a secret you find to access someone else's account or system.

## License

LeakTrail is free to use, change and share under the [MIT license](https://github.com/bamir/leaktrail/blob/main/LICENSE).
