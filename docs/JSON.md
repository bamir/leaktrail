# JSON output

`leaktrail scan --format json` prints one JSON object. Secrets are masked, as in every report. Author names and email addresses are included, so think before sharing the output.

`format_version` goes up when a field is removed or changes its meaning. New fields can appear at any time.

| Field | Meaning |
|---|---|
| `format_version` | Version of this format, currently 1 |
| `leaktrail_version` | Version of LeakTrail that made the report |
| `scan.files`, `scan.messages` | File versions, and commit and tag messages, that were scanned |
| `scan.skipped_binary`, `scan.skipped_large`, `scan.missing` | What was not scanned |
| `scan.is_shallow` | `true` if this copy has incomplete history |
| `scan.context_complete` | `false` if git could not read who added the secrets or changed the code, or the current files |
| `scan.code_files` | Files in the last commit that were checked for risky code or settings |
| `scan.code_complete` | `false` if some of those files could not be checked |
| `scan.baseline_hidden` | Findings left out because the `--baseline` file lists them. `null` without a baseline |
| `scan.dependencies` | Dependencies in the last commit with an exact version. `null` if `--check-dependencies` was not used |
| `scan.dependencies_unpinned` | Dependencies that were not looked up, because their exact version is not known |
| `scan.dependencies_complete` | `false` if a dependency file could not be read, or OSV did not answer |
| `findings` | One entry for each different secret, most severe first |
| `malicious_findings` | One entry for each piece of code that looks planted, most severe first |
| `code_findings` | One entry for each kind of risky code or setting on a line, most severe first |
| `dependency_findings` | One entry for each version of a dependency with known weaknesses, most severe first |

Each entry in `findings` has:

| Field | Meaning |
|---|---|
| `rule_id`, `name`, `severity`, `confidence`, `fix` | From the [detection rule](RULES.md) |
| `masked` | The secret with everything but a public prefix hidden |
| `still_present` | `true` if it is in the files at `HEAD`, `false` if it is only in the history, `null` if unknown |
| `introduced` | The first appearance: `commit`, `author`, `email`, `date` (ISO 8601) and `exact`. `null` if unknown |
| `locations` | Every place it was found: `kind`, `path`, `line`, `object_id`, `commit` and `still_present` |
| `in_tests` | `true` if every place is in tests, documentation or examples. The severity can then be lower than that of the rule |

- `exact` is `false` when older history is missing. The secret may then have been added before that commit, so `author` and `email` are `null`.
- `introduced.commit` is `null` when the secret is only in a tag message. The author is then whoever made the tag.
- `object_id` is the file version, commit or tag that holds the secret. `git show` with this id prints the real secret.
- A location's `commit` is the first one that had this content at this path.

Each entry in `malicious_findings` has:

| Field | Meaning |
|---|---|
| `rule_id`, `name`, `severity`, `description`, `fix` | From the [rules for malicious code](RULES.md#malicious-code) |
| `confidence` | `low` for patterns that harmless code often has too |
| `still_present` | `true` if it is in the files at `HEAD`, `false` if not, `null` if unknown |
| `branches` | The names of all branches whose last commit has it, such as `main` and `origin/main`. Empty if there are none, `null` if unknown |
| `introduced`, `locations` | As in `findings` |
| `in_tests` | `true` if every place is in tests, documentation or examples. With `low` confidence, the severity is then one level lower than that of the rule |

The code itself is not included. `git show` with an `object_id` prints that version of the file without running it.

Each entry in `code_findings` has:

| Field | Meaning |
|---|---|
| `rule_id`, `name`, `severity`, `description`, `fix` | From the rules for [code](RULES.md#risky-code) and [settings](RULES.md#risky-settings). The ids for settings start with `cfg-` |
| `confidence` | `low` if the value seems to have been checked first, or if this rule is often wrong |
| `cwe` | The number of the weakness in [CWE](https://cwe.mitre.org), such as `CWE-89` |
| `owasp` | Its group in the OWASP Top 10 of 2025, such as `A05:2025 Injection`. `null` if it is in none |
| `path`, `line` | Where the code is at `HEAD` |
| `object_id` | The file version |
| `last_changed` | The commit that last changed the line, with the same fields as `introduced`. `null` if unknown |
| `in_tests` | `true` if the file is in tests, documentation or examples. The severity is then one level lower than that of the rule |

The code itself is not included, because the line could contain a secret.

Each entry in `dependency_findings` has:

| Field | Meaning |
|---|---|
| `ecosystem`, `name`, `version` | The dependency. The ecosystem has the name that [OSV](https://osv.dev) uses, such as `npm`, `PyPI` or `WordPress:Plugin`. WordPress itself is `WordPress` |
| `severity` | That of its most serious weakness |
| `development` | `true` if it is only used for development, as far as the files tell |
| `paths` | The files at `HEAD` that name it |
| `fixed_version` | The version to update to. `null` if none is known to be free of the listed weaknesses |
| `newer_than` | Set instead of `fixed_version` when only the last affected version is known |
| `vulnerabilities` | The weaknesses: `id`, `aliases`, `summary`, `severity`, `fixed`, `last_affected` and `url` |
| `fix` | Steps to fix it |
