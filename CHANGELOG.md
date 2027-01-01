# Changes

## Not released yet

- Finds known patterns of malicious code in the whole git history and on every branch: web shells, disguised code, code that is downloaded and run, install steps that do this, code that sends secrets away, crypto miners and others. Shows who added it, when, and which branches still have it.
- `--fail-on` and the baseline cover these findings too. A baseline made by 0.9.0b1 still works, but does not hide them. Write a new one after checking them.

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
