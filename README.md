# LeakTrail

Find secrets and security weaknesses buried in your git history, and learn how to fix them.

> **Status: early development.** The scanner is not built yet. This repository currently holds the design, the roadmap and the project skeleton. Do not rely on it to protect a real project.

## Why

Deleting a password or API key from your code does not delete it from git. Anyone with a copy of the repository can still recover it from an old commit.

LeakTrail is designed to find those secrets, show where each one came from, and explain what to do next.

## Planned features

| Feature | Status |
|---|---|
| Scan every branch and tag for API keys, tokens, private keys and passwords | Planned |
| Show who added each secret, when, and whether it is still in the current code | Planned |
| HTML and JSON reports with secrets masked | Planned |
| Fix steps for each type of secret | Planned |
| Check source code for risky patterns | Planned |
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

For now, the only working command is:

```bash
leaktrail --version
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md): how the scanner will work
- [Roadmap](docs/ROADMAP.md): what gets built, and in what order
- [Detection rules](docs/RULES.md): the planned rule format
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## Responsible use

Only scan repositories that you own or have permission to test. Never use a secret you find to access someone else's account or system.

## License

No license has been chosen yet.
