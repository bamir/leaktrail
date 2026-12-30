# Security policy

## Reporting a problem

Please do not open a public issue for a security problem in LeakTrail.

If the **Security** tab of this repository shows **Report a vulnerability**, use that. Otherwise, contact the maintainer through their [GitHub profile](https://github.com/bamir) and ask for a private way to share the details.

Please include what happened, how to reproduce it, and the version you used. **Remove any real secrets from your report.**

We especially want to know about:

- raw secrets appearing in output, logs or files
- a scanned repository being able to run code
- a scanned repository being able to inject content into a report

## Supported versions

There is no release yet. Until then, only the latest code on `main` is supported.

## Responsible use

- Scan only repositories that you own or have permission to test.
- Do not use a secret you find to access an account or system.
- If you find someone else's secret by accident, tell them privately.

## If you find a leaked secret in your own repository

1. **Revoke or replace it first.** Assume it has already been copied.
2. Check the provider's access logs for use you do not recognize.
3. Remove it from the code, and load it from a secret manager or environment variable.
4. Clean the git history if needed, with a tool such as `git filter-repo`. This rewrites history, so coordinate with everyone who uses the repository.

Cleaning the history without revoking the secret does not make it safe.
