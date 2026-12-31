# LeakTrail

Find secrets and security weaknesses buried in your git history, and learn how to fix them.

> **Status: early development.** The first version of the scanner works, but it will miss some secrets and report some harmless values. Do not rely on it to protect a real project.

## Why

Deleting a password or API key from your code does not delete it from git. Anyone with a copy of the repository can still recover it from an old commit.

LeakTrail finds those secrets and shows where each one came from. It also explains what to do next.

## Features

| Feature | Status |
|---|---|
| Scan every branch and tag for API keys, tokens, private keys and likely passwords | Works |
| Mask secrets in all output | Works |
| Show who added each secret, when, and whether it is still in the current code | Works |
| JSON output | Works |
| HTML report with filters | Works |
| Fix steps for each type of secret | Works |
| Check the current code for risky patterns, such as SQL built from user input, in PHP, Python, JavaScript, TypeScript, React, Java, C# and Go | Works |
| Check code in other languages | Planned |
| Check dependencies for known vulnerabilities | Planned |
| Block new secrets before they are committed | Planned |

See the [roadmap](docs/ROADMAP.md) for the build order.

## Principles

- **Local first.** Your code stays on your computer.
- **Never expose a secret again.** Output is masked, and raw values are never saved.
- **Self-contained.** LeakTrail has its own detection engine and does not need another scanner installed.
- **Fixes, not just alerts.** Every finding should come with a clear next step.

## Development setup

Requires Python 3.11 or later, and git.

```bash
git clone https://github.com/bamir/leaktrail.git
cd leaktrail
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

## Usage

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

To see that version of the file, run `git show 3f2a9c81d0` in the repository. **This prints the real secret.**

Risky code in the last commit is listed after the secrets:

```
CRITICAL  SQL built from user input
  src/search.php:27
  A visitor can change this database query, and could read, change or delete data.
  line last changed by Ana <ana@example.com> on 2026-01-02 10:00 in commit 8d41c07be2
  rule: php-sql-injection, confidence: high
```

For a report with steps to fix each finding, save it as a web page and open it in your browser:

```bash
leaktrail scan path/to/repository --format html --output leaktrail-report.html
```

The page is one file and loads nothing from the internet. It hides the secrets, but shows author names, email addresses and file names, so think before sharing it.

For a machine-readable report, use `leaktrail scan --format json`. See the [JSON format](docs/JSON.md).

Things to know:

- The same secret in several places is one finding. The text report shows up to 5 places, and JSON shows all of them.
- `history only` does not mean safe. Anyone with a copy of the repository can still read the secret, so revoke it.
- "Still in the code" looks at the last commit of the branch you are on, not at changes you have not committed.
- The author is whoever the commit names. Git does not check this, so do not treat it as proof.
- Findings with `confidence: low` are likely passwords, not certain ones. Check them before acting.
- Binary files and files above 5 MB are skipped, and the summary says how many. Change the limit with `--max-file-size`.
- The code checks follow a value only inside one function, so they miss some weaknesses. See [the known limits](docs/ARCHITECTURE.md#risky-code). Finding nothing does not prove that the code is safe.
- `--output` works with every format, and replaces the file if it exists.
- A scan that finishes exits with code 0, even if it found something. Code 2 means it could not finish.

## Documentation

- [Architecture](docs/ARCHITECTURE.md): how the scanner works
- [Roadmap](docs/ROADMAP.md): what gets built, and in what order
- [Detection rules](docs/RULES.md): the rule format and how to add one
- [JSON output](docs/JSON.md): the fields in the JSON report
- [Benchmark](docs/BENCHMARK.md): how results compare with another scanner
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## Responsible use

Only scan repositories that you own or have permission to test. Never use a secret you find to access someone else's account or system.

## License

No license has been chosen yet.
