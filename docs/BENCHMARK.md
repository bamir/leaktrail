# Benchmark

LeakTrail is compared with established scanners to find out what it misses and what it wrongly reports. The other scanners are not part of LeakTrail.

## Three scanners on labelled files, January 2027

Compared with Gitleaks 8.30.1 and Betterleaks 2.0.3, all with their default settings. Betterleaks can also test keys at their providers. That was not used.

[CredData](https://github.com/Samsung/CredData) is a list of places in public projects, where people marked each value as a real secret, harmless or unclear. The 11,030 files of its 337 projects were committed once, so this measures detection and not history. They have 15,285 places with a real secret. CredData replaces the secrets with random ones of the same shape.

**Which numbers to trust.** LeakTrail was improved with this data. Misses were only looked at in half of the projects. The other half was only used to measure, so it shows better what to expect:

| Projects that were only measured: 3,568 real secrets | LeakTrail | Gitleaks | Betterleaks |
|---|---|---|---|
| Found | 1,088 (30%) | 760 (21%) | 1,625 (46%) |
| Reported in total | 1,478 | 991 | 3,020 |
| ... marked as harmless | 258 | 121 | 759 |
| ... marked as unclear | 97 | 15 | 461 |
| ... without a mark | 39 | 97 | 185 |

| All projects: 15,285 real secrets | LeakTrail | Gitleaks | Betterleaks |
|---|---|---|---|
| Found | 5,163 (34%) | 6,929 (45%) | 8,860 (58%) |
| Reported in total | 6,780 | 8,274 | 12,796 |
| ... marked as harmless | 1,213 | 1,106 | 2,223 |
| ... marked as unclear | 224 | 23 | 1,212 |
| ... without a mark | 207 | 235 | 519 |

**LeakTrail finds about a third of these secrets, and Betterleaks finds clearly more.** Whether LeakTrail or Gitleaks finds more depends on the projects: LeakTrail misses more than 3,000 keys in the text files of one single project. That project is in the half that was looked at.

By kind, in the projects that were only measured:

| Kind | Real | LeakTrail | Gitleaks | Betterleaks |
|---|---|---|---|---|
| Password | 1,126 | 370 | 36 | 793 |
| UUID used as a key | 979 | 103 | 171 | 172 |
| Token | 389 | 220 | 269 | 311 |
| Key | 288 | 64 | 137 | 172 |
| Secret | 240 | 134 | 96 | 109 |
| Password in an address | 137 | 61 | 0 | 43 |
| Private key | 125 | 125 | 125 | 125 |
| JSON Web Token | 97 | 93 | 86 | 86 |
| `Basic` authorization | 59 | 54 | 39 | 39 |

LeakTrail misses these on purpose or for lack of a sign that they are secret:

- Passwords in quotes that are made only of letters. Accepting them found 3 more of every 100 secrets in the half that was looked at, but also reported 25% more harmless values there.
- Keys and UUIDs under a name that does not say what they are.
- Passwords shorter than 6 characters.

Before this comparison, LeakTrail found 25% in the projects that were only measured, with 242 harmless values. To repeat it, see `benchmark/fetch_creddata.py` and `benchmark/compare.py`.

## Three scanners on whole histories, January 2027

The same versions, on the full history of six public projects. Nobody marked what is real here, so this shows how long a scan takes and how much there is to read. The files are those in which a scanner reported something, in any version.

| Project | Commits | Text in all versions | LeakTrail | Gitleaks | Betterleaks |
|---|---|---|---|---|---|
| gin | 2,137 | 0.1 GB | 37 s, 5 files | 7 s, 4 files | 2 s, 5 files |
| redis-py | 3,793 | 0.6 GB | 19 s, 18 files | 3 s, 8 files | 1 s, 35 files |
| Laravel framework | 44,101 | 1.8 GB | 37 s, 38 files | 64 s, 12 files | 80 s, 74 files |
| Bitwarden server | 14,544 | 1.5 GB | 540 s, 136 files | 78 s, 86 files | 9 s, 196 files |
| Jenkins | 41,634 | 2.5 GB | 54 s, 172 files | 15 s, 22 files | 87 s, 239 files |
| Grafana | 99,299 | 24.5 GB | 5,768 s, 540 files | 952 s, 276 files | 458 s, 923 files |

**Do not read the times as exact.** They come from one laptop that was doing other work, and LeakTrail took several times as long for the same work at another moment. LeakTrail was slower than Gitleaks in five of the six projects. It reads every version of a file as a whole, while the others read only the changes. Bitwarden is a password manager, so its texts are full of the names that LeakTrail has to look at more closely.

**A very large history can take more than an hour.** Grafana has 551,149 file versions, and LeakTrail needed 96 minutes for them, six times as long as Gitleaks. It finished normally, with all its processes together using less than 600 MB of memory. 52 files over the size limit of 5 MB were skipped.

## Milestone 1, December 2026

Compared with Gitleaks 8.30.0, using its default settings.

### Sample repository with fake secrets

`python tests/sample_repo.py NEW_FOLDER` built a repository with 58 fake secrets at the time: 45 deleted, 11 in the current code, one only on a side branch and one only on a tag.

| | Found | Missed |
|---|---|---|
| LeakTrail | 58 | 0 |
| Gitleaks | 41 | 17 |

**This comparison favors LeakTrail**, because the sample contains only the types LeakTrail was built to find. It shows that the supported types work. It does not show that LeakTrail is the better scanner: Gitleaks supports many more types.

### Real code

The published source of 23 open-source packages, including Django, SQLAlchemy, Ansible, Twisted, Express and webpack. It has 25,253 files, committed once, so this measures detection and not history.

| | Findings |
|---|---|
| LeakTrail | 511 |
| Gitleaks | 165 |

55 of the places Gitleaks reported are not in LeakTrail's results. Going through them:

- 34 come from Gitleaks' generic rule. Most are ordinary code, such as `key=attributes.PASSIVE_NO_INITIALIZE`. A few are test values under names LeakTrail does not check, such as `tenant_key` and `resource_key`.
- 21 are private keys or JSON Web Tokens. They are copies of a file LeakTrail had already reported under another path, incomplete examples in documentation, made-up keys such as `AAAA...`, or code that only mentions the header of a key. **One was a real gap:** a private key that was itself encoded in base64. It is found since the rules were extended.

LeakTrail's own findings are mostly test passwords and documentation examples:

- 267 are likely passwords. In a random sample of 60, almost all were test passwords such as `password123`. A few were not passwords at all.
- 159 are passwords in addresses, mostly documentation examples.

Neither scanner can tell a test password from a real one, so this is the main thing to improve. Since then, findings that are only in tests, documentation or examples rank lower. These numbers are from before that change.

### Fixed because of this comparison

- An encrypted private key was dropped because its random text happened to contain `xxxx`.
- Internal addresses such as `/v1/accounts:delete` were reported as passwords.
- `user:pass` and `scott:tiger`, the usual documentation examples, were reported as passwords in addresses.

## Milestone 4, December 2026

The PHP checks were run on the source of WordPress 6.8.3: 1,255 PHP files, 19 million characters. No other scanner was used here, so this shows how noisy the checks are, not what they miss.

They reported 33 lines, 20 with high and 13 with low confidence. Not all were reviewed. Some of those that were:

- `wp-includes/Requests/src/Transport/Curl.php` really turns certificate checks off, when its caller asks for that.
- `wp-includes/class-phpass.php` really uses MD5 for passwords, as part of an old format with many rounds.
- `wp-includes/functions.php` prints the name of a JSONP function from the address. Other code checks it first, which LeakTrail cannot see.

One mistake was fixed because of this test: a value that was turned into a number inside a `foreach` loop was still treated as user input.

## Checks for more languages, December 2026

The checks for Python, JavaScript, TypeScript, Java, C# and Go were run on the current code of Django, Redash, Outline, MinIO, Tomcat, Jellyfin and eShop, without their tests: 8,891 files, 56 million characters. As with PHP, this shows how noisy the checks are, not what they miss.

They reported 43 lines, 18 with high and 25 with low confidence. Not all were reviewed.

- 13 turn certificate checks off. Whether that is a problem depends on where the connection goes.
- 12 are HTML given to React without visible cleaning. Several are email templates that the project fills itself.
- 7 run text as code on purpose, such as the shell command of Django.
- 7 use user input in a redirect or a file path.
- 3 are tokens made with predictable random numbers. They only tell requests in the browser apart, so they are false alarms.
- 1 sends a password to an outside service as a SHA-1 hash.

**Later checks.** The checks added afterwards, such as `cors-any-site` and `weak-encryption`, were run on the current code of Django, Ansible, LangChain, the Python SDK of Sentry, n8n and webpack, with their tests: 39,280 files, though n8n and webpack were not complete. They reported 56 lines, 54 with low confidence.

- 49 are places where Django code turns off the protection against forged requests, mostly in tests.
- 5 are cookies that scripts can read, and 1 allows TLS 1.1. All 6 are in tests.
- 1 is in n8n, which allows whichever site asks to read its responses.

They were not run on real projects in PHP, Java, C# or Go, only on examples. The findings of the older checks on Django, Ansible, Sentry and n8n did not change.

**A PHP website.** The PHP checks were later tried on the code of a real website, which is not public, so its results are not listed here. They led to these fixes:

- A value that was escaped inside an `if` was still reported inside that same `if`. This affected every language.
- `array_map('intval', $values)` was not understood.
- Text responses, bundled JavaScript, and the MD5 step of old encrypted key files caused false alarms.
- Keys in lists that PHP has stored as text were missed.

**What they miss.** Practice projects with weaknesses on purpose show the main limit. In NodeGoat, DVNA, Juice Shop and the Docker labs of PyGoat, LeakTrail found many of the weaknesses that stay inside one function, such as `eval` of a form field and SQL built from a login. In GoVWA it found only one, because that project passes user input to other functions before using it.

False alarms that this test led to fixing include `StreamReader` reading the body of a request, a page address that was only changed and not replaced, and values cleaned by a class such as `HTMLFilter`.

## More secret types, December 2026

62 rules were added. Only these new rules were run on the current files of n8n, Django, Ansible, LangChain and the Python SDK of Sentry: 29,264 files, without their history. They reported nothing, so they add no false alarms there. This does not show what they miss. No other scanner was run this time.

The formats come from the documentation of the providers where they publish one, and otherwise from public lists of secret formats. For a few types, only the prefix is documented, so the rule accepts a range of lengths. The rules were tested with made-up keys, not with real ones.
