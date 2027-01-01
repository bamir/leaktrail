# Changes

## 0.9.0b1

The first beta.

- Finds secrets in the whole git history: 90 types of keys and tokens, and likely passwords.
- Shows who added each secret, when, and whether it is still in the current code.
- Checks the current code for risky patterns in PHP, Python, JavaScript, TypeScript, React, Java, C# and Go.
- Checks dependencies for known weaknesses, only with `--check-dependencies`.
- Writes text, JSON and HTML reports with steps to fix each problem. Secrets are always masked.
- Stops new secrets with a commit hook, and fails an automatic check with `--fail-on`.
- Hides known findings with a baseline file.

It still misses secrets. See the [benchmark](https://github.com/bamir/leaktrail/blob/main/docs/BENCHMARK.md).
