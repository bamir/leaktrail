# Detection rules

The rules for known secret types are in [`src/leaktrail/rules/known.toml`](../src/leaktrail/rules/known.toml). When two rules match the same text, the first one in the file wins.

Likely passwords are found by code instead of a rule, in `src/leaktrail/detectors/generic.py`.

## Example

Rules are written in TOML. This one describes a made-up provider:

```toml
[[rules]]
id = "acme-api-key"
name = "Acme API key"
pattern = '''\b(acme_live_[A-Za-z0-9]{32})\b'''
keywords = ["acme_live_"]
severity = "high"
confidence = "high"
fix = [
  "Create a new key in the Acme dashboard.",
  "Update your application to use the new key.",
  "Revoke the old key.",
  "Check the Acme access logs for use you do not recognize.",
]
```

## Fields

| Field | Required | Meaning |
|---|---|---|
| `id` | Yes | Unique name that never changes once released |
| `name` | Yes | Name shown in reports |
| `pattern` | Yes | Regular expression. The first group must capture only the secret |
| `keywords` | Yes | Plain text checked first, ignoring upper and lower case, so the slower pattern runs only when needed. A keyword at the start of the secret stays visible in reports, so it must never contain part of the secret itself |
| `severity` | Yes | `critical`, `high`, `medium` or `low` |
| `confidence` | Yes | `high` for known formats, `low` for generic matches |
| `min_entropy` | No | Minimum randomness score for the captured value, in bits per character |
| `fix` | Yes | Steps to make the leaked secret useless, in order |

## Writing a good rule

- Base the format on the provider's own documentation, and link to it in the pull request.
- Match as narrowly as the format allows.
- Avoid nested repeats such as `(a+)+`, which can make matching hang.
- Make sure the fix steps end with the old secret no longer working.
- Leave out taking the secret from the code and cleaning the history. The HTML report adds those steps to every finding.

## Risky code

The checks for risky code are not regular expressions, because they follow values through the code. The [architecture](ARCHITECTURE.md#risky-code) explains how. What reports say about each one is in the file of its language in [`src/leaktrail/rules/`](../src/leaktrail/rules), such as `php.toml` or `python.toml`, with `id`, `name`, `severity`, `description` and `fix`. Confidence is decided for each finding.

### PHP

| Rule | Finds |
|---|---|
| `php-sql-injection` | User input in a database query |
| `php-code-injection` | User input passed to `eval` and similar, or used as a function name |
| `php-command-injection` | User input in a system command |
| `php-file-inclusion` | User input in `include` or `require` |
| `php-unsafe-unserialize` | User input passed to `unserialize` |
| `php-path-traversal` | User input in a file path |
| `php-ssrf` | A web request to an address from user input |
| `php-xss` | User input printed without escaping |
| `php-tls-check-disabled` | Certificate checks turned off |
| `php-weak-password-hash` | MD5, SHA and similar used for a password |
| `php-open-redirect` | A redirect to an address from user input |
| `php-weak-random` | A token or password made with `rand`, `uniqid` and similar |
| `php-eval` | `eval` of text that is not fixed, without visible user input |

### Other languages

The id starts with the language, such as `py-sql-injection`.

| Rule | Finds | `py` | `js` | `java` | `cs` | `go` |
|---|---|---|---|---|---|---|
| `sql-injection` | User input in a database query | Yes | Yes | Yes | Yes | Yes |
| `code-injection` | User input run as code, such as with `eval` | Yes | Yes | Yes | Yes | |
| `command-injection` | User input in a system command | Yes | Yes | Yes | Yes | Yes |
| `template-injection` | User input used as a template, as in `render_template_string` | Yes | | | | |
| `unsafe-deserialization` | Unsafe loading of data, such as with `pickle`, `ObjectInputStream` or `BinaryFormatter` | Yes | | Yes | Yes | |
| `path-traversal` | User input in a file path | Yes | Yes | Yes | Yes | Yes |
| `ssrf` | A web request to an address from user input | Yes | Yes | Yes | Yes | Yes |
| `xss` | User input put in a page without escaping | Yes | Yes | Yes | Yes | Yes |
| `unescaped-html` | `dangerouslySetInnerHTML` in React without visible cleaning | | Yes | | | |
| `tls-check-disabled` | Certificate checks turned off | Yes | Yes | Yes | Yes | Yes |
| `weak-password-hash` | MD5, SHA and similar used for a password | Yes | Yes | Yes | Yes | Yes |
| `open-redirect` | A redirect to an address from user input | Yes | Yes | Yes | Yes | Yes |
| `weak-random` | A token or password made with predictable random numbers | Yes | Yes | Yes | Yes | Yes |
| `eval` | `eval` of text that is not fixed, without visible user input | Yes | Yes | | | |
| `debug-mode` | Flask started with `debug=True` | Yes | | | | |

`js` stands for JavaScript and TypeScript, with or without React.

Examples that should and should not match are in `tests/test_php.py` and in the `tests/examples_*.py` file of each other language. Add both when you change a check.

## Testing a rule

Each rule needs at least one value that should match and one similar value that should not. Add the matching value to `known_secrets()` in `tests/fakes.py`, and the tests will use it for both checks, for the sample repository and for the masking test.

**Never commit a real secret, even an expired one.** Build fake values while the test runs, so that no complete key is stored in the repository:

```python
fake_key = "acme_live_" + "a1B2" * 8
```

This also stops GitHub and other scanners from flagging our own tests.
