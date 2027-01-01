# Architecture

All five steps are built. Malicious code, risky code and dependencies are checked by separate steps, described under [Malicious code](#malicious-code), [Risky code](#risky-code) and [Dependencies](#dependencies).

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
- `git rev-list` gives one path for each blob, cut off at a line break. Step 3 finds all the full paths.

## 2. Detectors

**Known formats.** Many providers use a recognizable key format. These rules are precise and carry high confidence.

**Speed.** After the first 8 million characters, `workers.py` divides the texts over up to 8 processes. Each one sends back only masked values and keyed hashes, so raw secrets stay in the process that found them. The patterns for generic secrets are only tried where a name such as `password` was found, because trying them at every character is slow.

**Generic secrets.** Passwords have no fixed format. LeakTrail looks for assignments to names such as `password` or `secret`, then measures how random the value is. These findings carry lower confidence.

- A password in quotes needs a digit or a symbol. One made only of letters looks like an ordinary word or variable name, so it is missed. Without quotes, in settings and commands, 8 letters are enough.
- A value under a name such as `token` or `secret` needs at least 12 characters and a digit, because those names are common in ordinary code.
- Values with spaces are ignored, because they are almost always sentences.
- Values without quotes are only checked in configuration files, connection strings, commands such as `--password=value`, variables such as `DB_PASSWORD=value` and addresses such as `?token=value`.
- `Authorization` headers are checked too. A `Basic` value counts only if it decodes to a name and a password.
- Lists that PHP has stored as text, such as `s:6:"apiKey";s:32:"...";` in a cache file or a database copy, are checked as well.

**False alarm filters.** Placeholders such as `changeme` and `your-key-here`, references to environment variables, file paths, web addresses and version numbers are filtered out. Findings that are still wrong can be left out with a [baseline](#prevention).

## 3. Context

This step runs only when something was found.

- One pass of `git rev-list --all` and `git diff-tree` finds the commits that added the blobs with findings. Running `git log --find-object` for each blob would repeat that pass every time.
- The author, date and commit come from the earliest of those commits. A commit always counts as later than its parents, whatever its date says.
- In a shallow clone, everything in the oldest commit looks new. LeakTrail then says "in or before" and names no author.
- `git ls-tree` lists the files at `HEAD`.
- The secret is marked **still present** if it appears in the files at `HEAD`, and **history only** if it does not.
- The same secret in several places becomes one finding with several locations. If different rules matched it, the most severe one is shown.
- If git cannot read part of the history, the findings are still reported, with a warning that their context is incomplete.

"History only" does not mean safe. The secret must still be revoked.

## 4. Severity

| Factor | Effect | Status |
|---|---|---|
| Type of secret | A cloud admin key ranks above a low-access token | Built, set by each rule |
| Confidence | A known format ranks above a generic match | Built, set by each rule |
| Still present in the current code | Raises severity | Only listed first among findings of the same severity |
| Only in tests, documentation or examples | Lowers severity, but is still reported | Built, see below |

**Tests, documentation and examples** are recognized by path, in `detectors/places.py`: folders such as `tests` and `docs`, and files such as `api_test.go` and `README.md`.

- Rules for types that people often make up have a lower severity for these places, in `severity_in_tests`. They are likely passwords, passwords in addresses, JSON Web Tokens and private keys.
- Keys of a known service keep their severity, because a real one in a test works just as well for an attacker. They are listed after the others of the same severity.
- One place in an ordinary file or a message, even in the history, is enough to keep the full severity.
- Risky code there goes down by one level.
- The path can be misleading, so nothing is ever left out because of it.

Fix steps always put revoking the secret first and cleaning the history second. The steps for revoking come from the rule. The HTML report adds the steps that are the same for every secret: taking it out of the code, and cleaning the history.

## 5. Reports

All formats use the same list of findings. HTML reports are a single file that loads nothing from the internet. Text from the repository is escaped, because a scanned file could contain malicious HTML.

The HTML report has two more protections:

- A content security policy in the page allows only its own style and script, identified by their hashes. The browser refuses anything else.
- Commands that the reader is told to run never contain text from the repository, such as a file name. Only object ids are filled in. To remove a file from the history, the reader writes its path in a text file that `git filter-repo` reads.

`--output` writes to a temporary file first and then moves it into place, so a failed save leaves no partial report. It refuses to write to a symbolic link, or through a linked folder inside the scanned repository, because a hostile repository could point one at any of the user's files.

## Malicious code

`detectors/malicious.py` looks for known tricks of attackers in every file version of the history, during the same single pass. The [rules](RULES.md#malicious-code) are regular expressions, because following values through the code would be too slow for a whole history.

- The end of the file name decides which patterns are tried. Without a known one, the first line (`#!`) or `<?php` does. Files for people to read, such as `.md` and `.txt`, are left out, because they often describe attacks.
- A pattern runs only if the text contains certain plain words.
- Each line counts once. The same code in several files or file versions is one finding.
- A line that is only a comment is ignored.
- A copy in a file for people to read does not count as still being there.
- git gives one path for each file version. If the newest copy of some code is in a file for
  people to read, such as a `.txt`, an older copy under another name is not checked.

**Where it is now.** The context step tells who added the code and when, as for secrets. `git ls-tree` then lists the last commit of every local branch, and of every branch of a server as it was last fetched. Branches with the same files are read once. This runs only when something was found. Code that only a tag or a stash has counts as history.

**Severity.** A finding with low confidence goes down one level if it is only in tests, documentation or examples. One with high confidence does not, because attackers have hidden code in test files too.

**Known limits**

- Only the tricks in the list are found. An attacker who knows the list can avoid it.
- Binary files are not read, so code in compiled programs, archives and real pictures is missed.
- A file version is checked under one of its names. If a harmless name such as `notes.txt` comes first, a copy called `page.php` is missed.
- At most 50 lines are reported for one file version.
- Security tools and their tests contain such patterns on purpose, and are reported.
- The code is not shown, because it could contain a secret.

## Risky code

This step reads only the files at `HEAD`. Their contents come from the same single pass over the history, so no file is read twice. The end of the file name decides the language:

| Language | Files |
|---|---|
| PHP | `.php`, `.phtml`, `.inc`, `.php5`, `.php7`, `.php8` |
| Python | `.py`, `.pyw` |
| JavaScript, TypeScript and React | `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts` |
| Java | `.java` |
| C# | `.cs` |
| Go | `.go` |

JavaScript files that are mostly very long lines, such as the output of webpack, are left out too.

Minified files (`.min.js`), type declarations (`.d.ts`) and some generated files (`.pb.go`, `.designer.cs`, `.g.cs`, `.generated.cs`) are left out, because nobody edits them by hand.

After the checks, `git blame` finds the commit that last changed each line. Changes to spaces are ignored. This is often the commit that introduced the problem, but not always, so reports say "last changed".

Reports do not show the line of code itself, because it could contain a secret.

### PHP

1. `detectors/php/lexer.py` splits the code into tokens. Comments, HTML and the inside of strings are therefore never mistaken for code. The HTML is kept as text, because it decides whether an escaped value is safe.
2. `detectors/php/checks.py` goes through the tokens once and follows user input, such as `$_GET`, through variables and strings. It reports a problem when the input reaches something dangerous, such as a database query. Functions that make a value safe, such as `htmlspecialchars` for pages, are taken into account.
   - The place where the value is used counts too. A value from `real_escape_string` still needs quotes around it in the query, and `htmlspecialchars` does not stop a `javascript:` address at the start of a link.
   - A function sees only its own variables, those named by `global`, and those a closure lists after `use`.

### The other languages

They share one engine in `detectors/code/`, which works in the same way:

1. `lexer.py` splits the code into tokens and puts everything in brackets into a group. It knows the strings, comments and JSX of each language, and turns the indentation of Python into groups too.
2. `engine.py` follows user input through expressions, variables and calls.
3. `python.py`, `javascript.py`, `java.py`, `csharp.py` and `go.py` describe one language each: where user input comes from, what is dangerous, and what makes a value safe. They cover the standard library and common frameworks, such as Flask, Django, FastAPI, Express, NestJS, Next.js, React, Spring, ASP.NET Core, Entity Framework, Gin and Echo. `braces.py` reads the statements that JavaScript, Java and C# have in common.

To add a language, write such a file and its rules, and add it to `LANGUAGES` in `detectors/code/__init__.py`.

### Names of other tools

Each rule has a CWE number. `detectors/standards.py` turns it into a group of the OWASP Top 10 of 2025, from the lists that OWASP publishes. A weakness that is in no list has no group.

### Confidence and limits

**Confidence** is low when something seems to have checked the value first, such as `in_array` or `preg_match`, and for checks that are often false alarms.

A value that is cleaned inside a block, such as that of an `if`, counts as clean until the block ends. After that it may be either, because the block can be skipped.

**Known limits**

- A value is followed only inside one function. Input that reaches a query through a parameter, a class or another file is missed.
- The result of a function that LeakTrail does not know is treated as safe.
- The code is read from top to bottom, so loops and branches are only approximated.
- Data from the database is not treated as user input, so stored attacks are missed.
- In the languages other than PHP, functions, types and frameworks that LeakTrail does not know are not followed. Parameters count as user input only where the framework makes that clear, as with `@RequestParam` in Spring or the public actions of an ASP.NET controller.
- Settings are reported where they are written. LeakTrail does not know whether a cookie keeps someone signed in, or whether a form without protection matters, so these findings often have low confidence.
- Regular expressions from user input are not reported in Go, because its engine cannot hang on them.
- Templates in files of their own, such as Razor, Vue and JSP, are not read.
- In PHP, code after the short opening tag `<?` is not read. `<?php` and `<?=` are.
- `json_encode` output is reported with low confidence unless the same file sends a JSON header first, the output is inside a `<script>` tag, or `JSON_HEX_TAG` is used. A header sent from another file is not seen. Inside a `<script>` tag, the option `JSON_UNESCAPED_SLASHES` makes the output unsafe, and this is missed.
- In PHP, a `global` variable is followed only if it was set earlier in the same file, outside any function.
- Files nested more than 200 levels deep in PHP, or 100 in the other languages, are not checked. Real code is almost never like that. The report warns about it.

## Risky settings

`detectors/config/` checks files that describe how a project is built and run, also only at `HEAD`. The findings are handled like those of risky code. `detectors/languages.py` decides by the path which check reads a file: the first one that matches. The [rules](RULES.md#risky-settings) list what is found.

- Nothing is followed from one place to another. Each check looks for a setting that is risky by itself.
- Python has no reader for YAML, so `config/yaml.py` goes through the lines and tells the path and place of each value. `config/terraform.py` does the same for the blocks of Terraform. Neither runs or loads anything.
- A file ending in `.yml` counts as Kubernetes only if it has `apiVersion` and `kind`.

**Known limits**

- Settings on a server, in a cloud account or on GitHub are not in the repository, so they are not seen. A branch rule or a firewall may already prevent the problem.
- YAML lists and objects on one line are only read where a check expects them. Anchors, Helm values and Terraform variables are not filled in.
- Compose files are often only for development. Open ports and weak passwords in them have low confidence for that reason.
- A script from another site is only reported for well-known library servers, because many others change their scripts on purpose.
- CloudFormation, Ansible, GitLab CI and other systems are not checked.

## Dependencies

This step runs only with `--check-dependencies`. It is the only part of LeakTrail that uses the network.

1. `dependencies/files.py` reads names and exact versions from the dependency files at `HEAD`. It never starts a package manager, because that could run code of the repository.
2. `dependencies/osv.py` asks the [OSV](https://osv.dev) database which of them have known weaknesses. The first question covers up to 500 packages at once. The full records are then read only for the packages that have some.
3. Records of different databases that describe the same weakness become one.

| Language | Files with exact versions | Files used when there is no lock file |
|---|---|---|
| JavaScript | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` | `package.json` |
| PHP | `composer.lock`, `vendor/composer/installed.json` | `composer.json` |
| Python | `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock` and `==` in requirements files | `pyproject.toml` |
| Go | `go.mod` | |
| Java | `gradle.lockfile`, `pom.xml` | `build.gradle`, `build.gradle.kts` |
| C# | `packages.lock.json`, `Directory.Packages.props`, `packages.config` | project files such as `.csproj` |
| Rust, Ruby | `Cargo.lock`, `Gemfile.lock` | |
| WordPress | `wp-includes/version.php`, the header of each plugin, and `style.css` of each theme | |

**What is sent**

- Only package names and versions go to `api.osv.dev`. File names, code and secrets do not. Addresses are never sent, because they can contain passwords, and a name or version that looks like a secret is left out.
- For WordPress plugins and themes, only the name is sent. OSV has records for them but cannot compare their versions, and finds nothing when it is given one. LeakTrail reads all records of the plugin and compares the versions itself, in `dependencies/versions.py`.

**Severity** is the rating given by the GitHub database. Without one, it comes from the CVSS 3 score. A weakness with neither is reported as medium. A package that is itself an attack is critical.

**Known limits**

- Many WordPress records name only the last version known to be affected. The report then says to use a newer one, because it cannot tell whether that one is fixed.
- A private plugin or package with the same name as a public one is taken for the public one.
- Only the plugin itself is looked up in `wp-content/plugins`, not the packages inside it, because its maker updates those. This also leaves out the packages of a plugin that you wrote yourself, unless you scan its own repository.
- Dependencies without an exact version are counted, not looked up. In `pom.xml`, versions that come from another file are not known.
- LeakTrail does not check whether your code uses the weak part of a package.

## Prevention

**Staged files.** `leaktrail staged` compares the index with the last commit and reads both versions of each changed file. A secret is new if no old version of any changed file contains it, so moving a file or editing around an old secret does not stop a commit.

- `git commit -a` prepares the commit in a separate index and names it in `GIT_INDEX_FILE`. The check reads that one.
- Only the secret rules run here, not the checks for malicious or risky code. Commit messages are not checked.

**The hook.** `leaktrail install-hook` writes `pre-commit` in the hooks folder of the repository. It never replaces a file, and does not write to a folder named by `core.hooksPath`, which can be shared between repositories. The hook starts Python with `-P`, so that a file named `leaktrail.py` in the repository is not run instead.

**The baseline.** It must recognize a finding later without storing the secret or a hash of it:

| Finding | Recognized by |
|---|---|
| Secret | Rule, file version and line of any place where it was found. A file version never changes and stays in the history, so an old secret is still recognized after its file is edited, moved or copied |
| Malicious code | The same as a secret, so a copy of known code stays hidden, but other data to decode is new. If that data is in a variable elsewhere in the file, a change of it is not noticed. Findings about a whole file, such as scrambled JavaScript, are shown again after any change to that file |
| Risky code | Rule, path and the commit that last changed the line. Adding lines above it changes nothing, but editing the line makes it a new finding |
| Dependency | Name, version and all its weaknesses. A weakness published later makes it a new finding |

**Known limits**

- A secret in the baseline that is put back into the code is not reported again.
- In a shallow clone, old file versions are missing, so known secrets can look new. CI jobs need the whole history.
- Rewriting commits, or renaming a file, makes known risky code look new.

## Handling secrets safely

- Raw values stay in memory only while scanning. They are never logged, cached or written to a report.
- Masking happens when a finding is created, so no report can skip it. Only a public prefix such as `ghp_` stays visible.
- Plain hashes of secrets are not written to disk, because a hash of a weak password can be guessed. Duplicates are matched in memory with a random key that changes on every run.
- Any future check for whether a key still works must be off by default, and must send the key only to its own provider.

## Scanning untrusted repositories

A repository can be hostile. LeakTrail must:

- never run code, hooks or build steps from the repository it scans
- call git with argument lists, never through a shell
- only use git commands that never start external diff, text conversion or filter programs, and switch these off where git has them on, as in `git blame`
- ignore the repository's `blame.ignoreRevsFile` setting, which can hide who changed a line
- never let git contact a remote, because the repository's own settings can choose the program used for that
- never start a `git` program found inside the repository
- switch off `core.fsmonitor`, a setting that names a program for git to run
- ignore replacement objects and grafts, which can hide the real history
- escape control characters in file names before printing them
- keep rules simple enough that a crafted file cannot make matching hang, and read code in one pass with limited nesting

## Layout

```
src/leaktrail/
  cli.py          command line
  staged.py       check before a commit, and the hook that runs it
  baseline.py     known findings to leave out
  history.py      git history reader
  scanner.py      runs the detectors over the history
  workers.py      checks texts, on several processors if there are many
  detectors/      rule matching and randomness scoring
    malicious.py  patterns of planted code
    php/          checks for risky PHP code
    code/         checks for risky code in the other languages
    config/       checks for risky settings
    languages.py  which of these checks reads a file
    standards.py  OWASP groups
  rules/          rule files
  dependencies/   names and versions of dependencies, and the OSV lookup
  context.py      commit, author and current status, and who last changed a line
  findings.py     finding model and masking
  reports/        terminal, JSON and HTML output
tests/
```
