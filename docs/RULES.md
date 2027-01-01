# Detection rules

The rules for known secret types are in [`src/leaktrail/rules/known.toml`](../src/leaktrail/rules/known.toml). When two rules match the same text, the first one in the file wins.

Likely passwords (`generic-secret`) and passwords in `Authorization` headers (`basic-authorization`) are found by code instead of a rule, in `src/leaktrail/detectors/generic.py`.

## Secret types

There are 90 rules for known formats:

| Area | Services |
|---|---|
| Cloud and hosting | AWS, Amazon Bedrock, Google, Azure, Microsoft Entra, DigitalOcean, Cloudflare, Heroku, Vercel, Netlify, Fly.io, OpenShift |
| Code and packages | GitHub, GitLab, Bitbucket, Azure DevOps, npm, PyPI, RubyGems, NuGet, crates.io, Docker Hub, JFrog Artifactory, Buildkite, SonarQube |
| Infrastructure and secret stores | HashiCorp Vault, HCP Terraform, Pulumi, Doppler, 1Password, age, Tailscale |
| Databases and data | Supabase, PlanetScale, Neon, Databricks, Airtable, Pinecone |
| AI | OpenAI, Anthropic, Hugging Face, Groq, xAI, Perplexity, OpenRouter, Replicate, LangSmith, Tavily |
| Payments and shops | Stripe, Square, Shopify, Shippo |
| Messages and email | Slack, Discord, Telegram, Microsoft Teams, Twilio, SendGrid, Mailchimp, Mailgun, Brevo, Resend |
| Monitoring | Grafana, Sentry, New Relic, Dynatrace, PostHog |
| Work tools | Atlassian, Notion, Asana, Figma, Linear, HubSpot, Dropbox, Contentful, Mapbox, Facebook, Postman |
| Any service | Private keys, also when encoded in base64, JSON Web Tokens, passwords in addresses |

Some services also have keys without a recognizable format. Those are found only when they are stored under a name such as `api_key` or `secret`.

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
| `severity_in_tests` | No | Severity when the secret is only in tests, documentation or examples. For types that people often make up |
| `min_entropy` | No | Minimum randomness score for the captured value, in bits per character |
| `fix` | Yes | Steps to make the leaked secret useless, in order |

## Writing a good rule

- Base the format on the provider's own documentation, and link to it in the pull request.
- Match as narrowly as the format allows.
- If the prefix is short enough to appear in ordinary encoded data, such as `EAAA`, also ask for a quote, `=` or `:` right before it.
- Avoid nested repeats such as `(a+)+`, which can make matching hang.
- Make sure the fix steps end with the old secret no longer working.
- Leave out taking the secret from the code and cleaning the history. The HTML report adds those steps to every finding.

## Risky code

The checks for risky code are not regular expressions, because they follow values through the code. The [architecture](ARCHITECTURE.md#risky-code) explains how. What reports say about each one is in the file of its language in [`src/leaktrail/rules/`](../src/leaktrail/rules), such as `php.toml` or `python.toml`, with `id`, `cwe`, `name`, `severity`, `description` and `fix`. `cwe` is the number of the weakness in [CWE](https://cwe.mitre.org). The group in the OWASP Top 10 follows from it, in `src/leaktrail/detectors/standards.py`. Confidence is decided for each finding.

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
| `php-variable-overwrite` | User input passed to `extract`, or to `parse_str` without a second argument |
| `php-template-injection` | User input used as a Twig or Blade template |
| `php-ldap-injection` | User input in a search of a directory |
| `php-xpath-injection` | User input in a search of XML |
| `php-mail-injection` | User input in the headers of `mail` |
| `php-xxe` | `LIBXML_NOENT` or `LIBXML_DTDLOAD`, which let XML load outside files |
| `php-weak-encryption` | DES, RC4, ECB and similar |
| `php-cors-any-site` | Any site that asks is allowed to read responses |
| `php-insecure-cookie` | A cookie that scripts can read |
| `php-unsafe-upload` | An uploaded file that keeps the name that the visitor chose, which can end in `.php` |
| `php-unsafe-compare` | A signature made with `hash_hmac` that is compared with `==` or `===` instead of `hash_equals` |
| `php-mass-assignment` | Everything that was sent, `$request->all()`, saved in a Laravel model |
| `php-debug-mode` | `WP_DEBUG` or `display_errors` turned on |

### Other languages

The id starts with the language, such as `py-sql-injection`.

| Rule | Finds | `py` | `js` | `java` | `cs` | `go` |
|---|---|---|---|---|---|---|
| `sql-injection` | User input in a database query | Yes | Yes | Yes | Yes | Yes |
| `code-injection` | User input run as code, such as with `eval` | Yes | Yes | Yes | Yes | |
| `command-injection` | User input in a system command | Yes | Yes | Yes | Yes | Yes |
| `template-injection` | User input used as a template, as in `render_template_string` | Yes | Yes | Yes | | Yes |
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
| `debug-mode` | Flask started with `debug=True`, or `DEBUG = True` in the settings of Django | Yes | | | | |
| `nosql-injection` | User input as an object in a MongoDB search, or in `$where` | | Yes | | | |
| `ldap-injection` | User input in a search of a directory | Yes | | Yes | Yes | Yes |
| `xpath-injection` | User input in a search of XML | Yes | Yes | Yes | Yes | |
| `jndi-injection` | User input passed to `lookup` | | | Yes | | |
| `regex-injection` | User input used as a regular expression, which can hang the server | Yes | Yes | Yes | Yes | |
| `xxe` | An XML reader that can load outside files | Yes | Yes | Yes | Yes | |
| `unsafe-archive` | `extractall` of a tar file without a filter | Yes | | | | |
| `jwt-not-verified` | A sign-in token accepted without checking its signature | Yes | Yes | Yes | Yes | Yes |
| `ssh-host-unchecked` | An SSH server accepted without checking its key | Yes | | Yes | | Yes |
| `old-tls` | TLS before version 1.2 allowed | Yes | Yes | Yes | Yes | Yes |
| `weak-encryption` | DES, RC4, ECB and similar | Yes | Yes | Yes | Yes | Yes |
| `cors-any-site` | Any site that asks is allowed to read responses | Yes | Yes | Yes | Yes | Yes |
| `csrf-disabled` | Protection against forged requests turned off | Yes | | Yes | Yes | |
| `insecure-cookie` | A cookie that scripts can read, or that is sent without encryption | Yes | Yes | Yes | Yes | Yes |
| `electron-unsafe-window` | An Electron window with its protections turned off | | Yes | | | |
| `unsafe-compare` | A signature compared with `==`, which can reveal it bit by bit | Yes | Yes | | | Yes |
| `mass-assignment` | Everything that was sent, `req.body`, saved in a database model | | Yes | | | |

`js` stands for JavaScript and TypeScript, with or without React.

Examples that should and should not match are in `tests/test_php.py` and in the `tests/examples_*.py` file of each other language. Add both when you change a check.

## Risky settings

These checks are in `src/leaktrail/detectors/config/`, and run on the files of the last commit. What reports say about them is in `src/leaktrail/rules/config.toml`. They are part of `code_findings` in the JSON report.

| Rule | Severity | Finds |
|---|---|---|
| `cfg-actions-script-injection` | High | Text that a stranger can choose, such as the title of an issue, inside a command or script |
| `cfg-actions-untrusted-checkout` | Critical | `pull_request_target` and similar that get the code of the pull request |
| `cfg-actions-unpinned` | Low | An action of someone else without the id of a commit. Certain for a branch, less so for a version. Those of `actions` and `github` are left out |
| `cfg-actions-all-permissions` | Medium | `permissions: write-all` |
| `cfg-actions-all-secrets` | Medium | `toJSON(secrets)` |
| `cfg-docker-root` | Low | A last stage that runs as `root`. Less certain if no user is named, because the base image may name one |
| `cfg-docker-unpinned-image` | Low | `FROM` without a version, or with `latest` |
| `cfg-tls-check-disabled` | Medium | `curl -k`, `wget --no-check-certificate` and similar, in Dockerfiles, workflows and shell scripts |
| `cfg-unencrypted-download` | High | A script from an `http://` address that is run right away |
| `cfg-container-privileged` | High | `privileged: true`, or the rights `ALL` or `SYS_ADMIN` |
| `cfg-container-socket` | High | The socket of Docker or containerd inside a container |
| `cfg-database-port` | Medium | A port of a database that Compose opens to the network |
| `cfg-default-password` | Medium | A password such as `admin` or `postgres` in a Compose file, or a database without one |
| `cfg-kubernetes-host-access` | Medium | `hostNetwork`, `hostPID` and `hostIPC` |
| `cfg-kubernetes-all-rights` | High | All actions on all resources, or the role `cluster-admin` |
| `cfg-cloud-open-port` | High | SSH, remote desktop or a database open to every address, in AWS, Google Cloud and Azure |
| `cfg-cloud-public-files` | High | Storage that everyone can read |
| `cfg-cloud-public-database` | High | `publicly_accessible = true` |
| `cfg-cloud-not-encrypted` | Medium | `storage_encrypted = false` and similar |
| `cfg-cloud-all-rights` | High | An AWS policy that allows all actions on all resources |
| `cfg-debug-mode` | Medium | Debug mode in `.env` files, `php.ini`, `.htaccess` and `web.config` |
| `cfg-directory-listing` | Low | `autoindex on` in nginx, or `Options Indexes` in Apache |
| `cfg-old-tls` | Medium | SSL or TLS before version 1.2 in nginx or Apache |
| `cfg-script-without-check` | Low | A script from a public library server, such as cdnjs, without `integrity` |

Examples that should and should not match are in `tests/test_settings.py`. Add both when you change a check.

## Malicious code

These checks are patterns in `src/leaktrail/detectors/malicious.py`, and run on every file version of the history. What reports say about them is in `src/leaktrail/rules/malicious.toml`.

| Rule | Finds |
|---|---|
| `mal-known-web-shell` | The marker of a well-known web shell |
| `mal-web-shell` | PHP that runs what a visitor sends, as a whole. A mistake such as a visitor's value inside a longer command is [risky code](#risky-code) instead |
| `mal-hidden-code` | Code that is decoded and then run, in PHP, JavaScript, Python, shell and PowerShell |
| `mal-hidden-name` | The name of a dangerous function put together from pieces or codes |
| `mal-remote-code` | Code that is downloaded and then run. In shell scripts, only from a bare IP address, a tunnel or a site for pasted text, because many harmless installers work like this |
| `mal-install-script` | An install step of npm, Composer or Python that downloads something or runs hidden code, or a VS Code task that does so when the folder is opened |
| `mal-reverse-shell` | A connection that lets another computer run commands |
| `mal-sends-secrets` | All environment variables, key files or typed passwords sent to another computer |
| `mal-throwaway-address` | Addresses of services such as webhook.site, which show what is sent to them |
| `mal-crypto-miner` | Miners, and the addresses they connect to |
| `mal-hidden-admin` | WordPress code that leaves a user out of the list of users |
| `mal-php-in-image` | PHP code in a file named as a picture, or a server setting that runs such files |
| `mal-out-of-sight` | Code behind a long row of spaces |
| `mal-invisible-text` | A long row of invisible characters |
| `mal-reordered-text` | Characters that show code in another order than it runs |
| `mal-scrambled-code` | JavaScript made unreadable by a tool |

To add a check:

- Add what it should find, and something harmless that is similar, to `tests/examples_malicious.py`. Put a `~` in the middle of the words that matter, so that the file holds no real attack. Antivirus programs block files that do.
- Give every repeat in the pattern a limit, and list plain words that the text must contain, so that the pattern seldom runs.

## Testing a rule

Each rule needs at least one value that should match and one similar value that should not. Add the matching value to `known_secrets()` in `tests/fakes.py`, and the tests will use it for both checks, for the sample repository and for the masking test.

**Never commit a real secret, even an expired one.** Build fake values while the test runs, so that no complete key is stored in the repository:

```python
fake_key = "acme_live_" + "a1B2" * 8
```

This also stops GitHub and other scanners from flagging our own tests.
