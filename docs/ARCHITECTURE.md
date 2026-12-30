# Architecture

Steps 1 and 2 are built, with a basic terminal report. Steps 3 and 4 and the other reports are still a plan.

## Overview

```
git repository
      |
      v
1. History reader    lists each unique file version once
      |
      v
2. Detectors         match rules and score randomness
      |
      v
3. Context           who, when, which commit, still in the code?
      |
      v
4. Severity          ranks findings and adds fix steps
      |
      v
5. Reports           terminal, JSON, HTML (always masked)
```

## 1. History reader

Git stores identical file content only once, as an object called a blob. LeakTrail reads each blob once instead of reading the changes in every commit, so unchanged content is never scanned twice.

- `git rev-list --objects --all` lists everything reachable from any branch or tag, with file paths.
- `git cat-file --batch-check` adds the type and size of each object, so trees and large files are never loaded.
- `git cat-file --batch` streams the contents through a single process.
- Binary files and files above a size limit are skipped. The report states how many were skipped.
- Commit and tag messages are scanned too, because people paste secrets there.

**Known limits**

- A shallow clone has incomplete history. LeakTrail must detect this and warn the user.
- Commits that no branch, tag or stash points to are not covered by the first version.
- In a partial clone, file contents that were never downloaded cannot be scanned. LeakTrail does not download them. It counts them and warns the user.
- If a file name contains a line break, only the part before it is shown, because that is all git lists.
- When several files have identical content, only one of the paths is shown. Step 3 will add the others.

## 2. Detectors

**Known formats.** Many providers use a recognizable key format. These rules are precise and carry high confidence.

**Generic secrets.** Passwords have no fixed format. LeakTrail looks for assignments to names such as `password` or `secret`, then measures how random the value is. These findings carry lower confidence.

- A password needs a digit or a symbol. One made only of letters looks like an ordinary word or variable name, so it is missed.
- A value under a name such as `token` or `secret` needs at least 12 characters and a digit, because those names are common in ordinary code.
- Values with spaces are ignored, because they are almost always sentences.
- Values without quotes are only checked in configuration files and connection strings.

**False alarm filters.** Placeholders such as `changeme` and `your-key-here`, references to environment variables, file paths, web addresses and version numbers are filtered out. Letting the user allow specific values is planned with the baseline file in milestone 6.

## 3. Context

This step runs only for blobs that contain a finding, which keeps it fast.

- `git log --all --find-object=<blob>` finds the commits that added or removed the blob.
- The author, date and commit come from the earliest of those commits.
- The secret is marked **still present** if it appears in the files at `HEAD`, and **history only** if it does not.
- The same secret in several places becomes one finding with several locations.

"History only" does not mean safe. The secret must still be revoked.

## 4. Severity

| Factor | Effect |
|---|---|
| Type of secret | A cloud admin key ranks above a low-access token |
| Confidence | A known format ranks above a generic match |
| Still present in the current code | Raises severity |
| Located in tests or examples | Lowers severity, but is still reported |

Fix steps always put revoking the secret first and cleaning the history second.

## 5. Reports

All formats use the same list of findings. HTML reports are a single file that loads nothing from the internet. Text from the repository is escaped, because a scanned file could contain malicious HTML.

## Handling secrets safely

- Raw values stay in memory only while scanning. They are never logged, cached or written to a report.
- Masking happens when a finding is created, so no report can skip it. Only a public prefix such as `ghp_` stays visible.
- Plain hashes of secrets are not written to disk, because a hash of a weak password can be guessed. Duplicates are matched in memory with a random key that changes on every run.
- Any future check for whether a key still works must be off by default, and must send the key only to its own provider.

## Scanning untrusted repositories

A repository can be hostile. LeakTrail must:

- never run code, hooks or build steps from the repository it scans
- call git with argument lists, never through a shell
- only use git commands that never start external diff, text conversion or filter programs
- never let git contact a remote, because the repository's own settings can choose the program used for that
- never start a `git` program found inside the repository
- ignore replacement objects and grafts, which can hide the real history
- escape control characters in file names before printing them
- keep rules simple enough that a crafted file cannot make matching hang

## Layout

Files marked with `*` do not exist yet.

```
src/leaktrail/
  cli.py          command line
  history.py      git history reader
  scanner.py      runs the detectors over the history
  detectors/      rule matching and randomness scoring
  rules/          rule files
* context.py      commit, author and current status
  findings.py     finding model and masking
  reports/        terminal output (JSON* and HTML*)
tests/
```
