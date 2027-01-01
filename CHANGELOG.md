# Changes

## Not released yet

- Finds known patterns of malicious code in the whole git history and on every branch: web shells, disguised code, code that is downloaded and run, install steps that do this, code that sends secrets away, crypto miners and others. Shows who added it, when, and which branches still have it.
- Checks the current settings of GitHub Actions, Docker, Compose, Kubernetes, Terraform, web servers and `.env` files for risky choices, such as code of strangers that runs with your secrets, or a database open to the internet. They are in the same list as risky code, so `--fail-on` can now stop on them.
- Finds more risky code: uploads that keep the name of the visitor, signatures compared with `==`, saving everything that was sent, and debug mode in WordPress, PHP and Django.
- Shows the CWE number of risky code and settings, and the group in the OWASP Top 10 of 2025. JSON has them in `cwe` and `owasp`.
- The HTML report starts with links to the most urgent findings.
- `--fail-on` and the baseline cover malicious code too. A baseline made by 0.9.0b1 still works, but does not hide them. Write a new one after checking them.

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
