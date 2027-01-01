# Roadmap

Each milestone should be useful by itself. There are no fixed dates.

## 0. Project setup

- [x] Name, documentation and design
- [x] Python package skeleton and tests
- [x] Choose a license: MIT

## 1. History reader and secret detection

- [x] Read every unique file version from all branches and tags
- [x] Rules for about 25 well-known secret types, later extended to 90 rules
- [x] Generic password detection with randomness scoring
- [x] False alarm filters

**Done when:** it finds every planted secret of a supported type in a test repository, including deleted ones.

## 2. Context

- [x] Commit, author and date for each finding
- [x] Mark findings as still present or history only
- [x] Merge duplicates
- [x] Masked terminal output
- [x] JSON output

**Done when:** no raw secret appears in any output, confirmed by an automated test.

## 3. HTML report

- [x] Single-file report with severity and filters
- [x] Fix steps for each secret type

**Done when:** someone who has never used the tool can follow the report to fix a leak.

## 4. Code vulnerability patterns

- [x] Choose the first language: PHP
- [x] About 10 patterns, such as SQL built from user input, `eval`, disabled certificate checks and weak hashing
- [x] The same kinds of patterns for Python, JavaScript with TypeScript and React, Java, C# and Go
- [x] More patterns, such as weak encryption, unsafe XML readers, unchecked sign-in tokens and access for every site

Only current code is scanned here. History is used to show who last changed the line, and when.

## 5. Dependency check

- [x] Read dependency files
- [x] Compare versions with the [OSV](https://osv.dev) database
- [x] WordPress itself, its plugins and its themes

This step needs internet access and sends package names and versions to OSV, so it is off unless `--check-dependencies` is used.

## 6. Prevention

- [x] Pre-commit hook
- [x] CI support with a failing exit code
- [x] Baseline file, so existing projects see only new findings

## 7. Malicious code

- [x] Known patterns of planted code, in every file version of the history
- [x] Who added it, when, and which branches still have it
- [x] In the text, JSON and HTML reports, `--fail-on` and the baseline

**Done when:** every example in the tests is found, and large real projects give almost no false alarms.

## 8. Settings and audit names

- [x] Risky settings in GitHub Actions, Docker, Compose, Kubernetes, Terraform, web servers and `.env` files
- [x] More code checks: unsafe uploads, signatures compared in an unsafe way, saving everything that was sent, and debug mode
- [x] CWE numbers and OWASP Top 10 groups for risky code and settings
- [x] The most urgent findings first in the HTML report

**Done when:** every example in the tests is found, and real projects give almost no false alarms.

## Measuring quality

From milestone 1 onward, results are compared with established scanners. We record what LeakTrail misses and what it wrongly reports. The other scanners are a benchmark only, never part of LeakTrail.

The results are in [BENCHMARK.md](BENCHMARK.md).
