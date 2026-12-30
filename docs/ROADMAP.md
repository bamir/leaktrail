# Roadmap

Each milestone should be useful by itself. There are no fixed dates.

## 0. Project setup

- [x] Name, documentation and design
- [x] Python package skeleton and tests
- [ ] Choose a license

## 1. History reader and secret detection

- [x] Read every unique file version from all branches and tags
- [x] Rules for about 25 well-known secret types
- [x] Generic password detection with randomness scoring
- [x] False alarm filters

**Done when:** it finds every planted secret of a supported type in a test repository, including deleted ones.

## 2. Context

- [ ] Commit, author and date for each finding
- [ ] Mark findings as still present or history only
- [ ] Merge duplicates
- [x] Masked terminal output
- [ ] JSON output

**Done when:** no raw secret appears in any output, confirmed by an automated test.

## 3. HTML report

- [ ] Single-file report with severity and filters
- [ ] Fix steps for each secret type

**Done when:** someone who has never used the tool can follow the report to fix a leak.

## 4. Code vulnerability patterns

- [ ] Choose the first language
- [ ] About 10 patterns, such as SQL built from user input, `eval`, disabled certificate checks and weak hashing

Only current code is scanned here. History is used to show when a problem was introduced.

## 5. Dependency check

- [ ] Read dependency files
- [ ] Compare versions with the [OSV](https://osv.dev) database

This step needs internet access and sends package names and versions to OSV, so it will be optional.

## 6. Prevention

- [ ] Pre-commit hook
- [ ] CI support with a failing exit code
- [ ] Baseline file, so existing projects see only new findings

## Measuring quality

From milestone 1 onward, results are compared with an established scanner on the same test repository. We record what LeakTrail misses and what it wrongly reports. The other scanner is a benchmark only, never part of LeakTrail.

The results are in [BENCHMARK.md](BENCHMARK.md).
