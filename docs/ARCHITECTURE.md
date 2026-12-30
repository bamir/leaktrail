# Architecture

This is the planned design. Nothing described here is built yet.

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
- `git cat-file --batch` streams the contents through a single process.
- Binary files and files above a size limit are skipped. The report states how many were skipped.
- Commit messages are scanned too, because people paste secrets there.

**Known limits**

- A shallow clone has incomplete history. LeakTrail must detect this and warn the user.
- Commits that no branch or tag points to are not covered by the first version.

## 2. Detectors

**Known formats.** Many providers use a recognizable key format. These rules are precise and carry high confidence.

**Generic secrets.** Passwords have no fixed format. LeakTrail looks for assignments to names such as `password` or `secret`, then measures how random the value is. These findings carry lower confidence.

**False alarm filters.** Placeholders such as `changeme` and `your-key-here`, references to environment variables, and values the user has allowed are filtered out.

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
- Masking happens when a finding is created, so no report can skip it.
- Plain hashes of secrets are not written to disk, because a hash of a weak password can be guessed. Duplicates are matched in memory with a random key that changes on every run.
- Any future check for whether a key still works must be off by default, and must send the key only to its own provider.

## Scanning untrusted repositories

A repository can be hostile. LeakTrail must:

- never run code, hooks or build steps from the repository it scans
- call git with argument lists, never through a shell
- turn off external diff and text conversion programs when calling git
- keep rules simple enough that a crafted file cannot make matching hang

## Planned layout

```
src/leaktrail/
  cli.py          command line (exists, version only)
  history.py      git history reader
  detectors/      rule matching and randomness scoring
  rules/          rule files
  context.py      commit, author and current status
  findings.py     finding model and masking
  reports/        terminal, JSON and HTML output
tests/
```
