# Contributing

LeakTrail is at an early stage, so please open an issue before starting a large change.

## Setup

Follow the development setup in the [README](README.md#development-setup), then create a branch:

```bash
git checkout -b short-description
```

## Before opening a pull request

- Run `pytest` and make sure everything passes.
- Add a test for any behavior you add or change.
- Update the documentation if users will notice the change.
- Keep each pull request to one topic.

Your contribution will be shared under the [MIT license](LICENSE).

## Rules that always apply

- **Never commit a real secret**, even an expired one. See [testing a rule](docs/RULES.md#testing-a-rule) for how to create fake ones.
- Never print, log or save an unmasked secret.
- Never run code from a repository being scanned.
- Discuss new runtime dependencies in an issue first.

## Reporting bugs

Include your operating system, Python version, git version and LeakTrail version. Remove any secrets from the output before posting it.

For security problems, follow the [security policy](SECURITY.md) instead.
