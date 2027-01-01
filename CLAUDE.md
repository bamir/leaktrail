# LeakTrail

A command line tool that finds secrets, malicious code and security weaknesses in git history, shows where each came from, and explains how to fix it.

**Status:** all eight milestones are built: secret detection and known patterns of malicious code over the whole history, who added each secret and when, text, JSON and HTML reports with fix steps, checks for risky code in PHP, Python, JavaScript, TypeScript, React, Java, C# and Go, checks for risky settings in build and server files, an optional check of dependencies, and prevention with a commit hook, a failing exit code and a baseline file. The first release, the 0.9 beta, is on PyPI. Publishing a new version needs the maintainer's go-ahead.

## Commands

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
leaktrail scan path/to/repository
```

## Where things are

- `docs/ARCHITECTURE.md`: scanner design. Read it before changing scanning code.
- `docs/ROADMAP.md`: milestones and what "done" means for each. Tick items off as they are finished.
- `docs/RULES.md`: detection rule format. `docs/JSON.md`: JSON output format.
- `src/leaktrail/`: the package. `tests/`: pytest tests.

## Decisions already made

- **Our own detection engine.** Do not call or bundle Gitleaks, TruffleHog, Betterleaks or similar. They may be used only as a benchmark, outside the package.
- **Python 3.11 or later, standard library only at runtime.** Ask before adding a runtime dependency.
- **Read each unique blob once** with `git rev-list --objects --all` and `git cat-file --batch`. Do not scan commit by commit.
- **Rules for well-known secret types** (90 so far, listed in `docs/RULES.md`), plus lower-confidence detection of generic passwords.
- **Vulnerability patterns run on current code only.** History is used to show who last changed the line, and when.
- **Vulnerability patterns cover PHP, Python, JavaScript with TypeScript and React, Java, C# and Go.** PHP was first and has its own engine. The others share one in `src/leaktrail/detectors/code/`.
- **Risky settings are checked at `HEAD` only,** in `src/leaktrail/detectors/config/`, and are reported with risky code. Report only what is risky by itself, and leave out what most projects do on purpose.
- **Every rule for code and settings has a CWE number.** The OWASP group comes from `src/leaktrail/detectors/standards.py`.
- **Malicious code is searched with patterns in the whole history** and on all branches, in `src/leaktrail/detectors/malicious.py`. Keep them precise: a few sure signs are worth more than many doubtful ones.
- **Dependencies are looked up in OSV** only with `--check-dependencies`. OSV cannot compare WordPress versions, so LeakTrail does that itself.
- **The baseline holds no hash of a secret.** It names file versions and lines instead.
- **Fix steps put revoking the secret first** and cleaning the history second.
- **The tool runs locally.** Anything that uses the network must be optional and off by default.
- **The license is MIT.**

## Rules that always apply

- Never print, log, cache or save an unmasked secret. Mask it when the finding is created.
- Never commit a real secret, even an expired one. Build fake ones while the test runs, so that no complete key is in the source.
- Treat scanned repositories as hostile. Never run their code or hooks, never pass their data through a shell, and escape their text in reports.
- Do not write plain hashes of secrets to disk.
- Avoid regular expressions with nested repeats, which can hang on crafted input.

## Working on this project

- Work on a branch and open a pull request. Do not push directly to `main`.
- Add tests with every behavior change, and run `pytest` before committing.
- For detection changes, test both a value that should match and a similar one that should not.
- Update the docs when behavior changes. The README must not claim a feature works before it does.
- Keep code samples in tests from looking like malware. Windows Defender blocked a test file with a one-line PHP `eval` of user input. Break such samples up with `~`, as in `tests/examples_malicious.py`.
- This repository is public. Keep private notes and personal details out of it.
