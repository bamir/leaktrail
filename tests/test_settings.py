"""Risky settings in build, deployment and server files."""

import time
import textwrap

import pytest

from leaktrail.detectors.code.language import TooDeep
from leaktrail.detectors.languages import ALL, language_of
from leaktrail.detectors.config import SETTINGS, yaml
from leaktrail.scanner import scan
from examples_malicious import clean
from sample_repo import SampleRepo
from test_context import commit

WORKFLOW = ".github/workflows/a.yml"


def workflow(trigger, steps, job=""):
    return (
        f"on: {trigger}\njobs:\n  a:\n    runs-on: ubuntu-latest\n{job}    steps:\n"
        + textwrap.indent(steps, "      ")
    )


THEIR_CODE = """- uses: actions/checkout@v7
  with:
    ref: ${{ github.event.pull_request.head.sha }}
"""
BUILD = "- run: npm test\n"
COMPOSE = "services:\n  db:\n    image: postgres:17\n"
POD = "apiVersion: v1\nkind: Pod\nspec:\n"
ROLE = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nrules:\n"
INGRESS = """resource "aws_security_group" "a" {
  ingress {
    from_port   = %s
    to_port     = %s
    protocol    = "tcp"
    cidr_blocks = [%s]
  }
}
"""
GOOGLE = """resource "google_compute_firewall" "a" {
  %s
  allow {
    protocol = "tcp"
    ports    = ["%s"]
  }
  %s
}
"""
AZURE = """resource "azurerm_network_security_rule" "a" {
  direction = "%s"
  access = "Allow"
  destination_port_range = "3389"
  source_address_prefix = "*"
}
"""

# rule: (path, text, line, is certain)
RISKY = {
    "actions-script-injection": [
        (WORKFLOW, workflow("issues", "- run: echo ${{ github.event.issue.title }}\n"), 6, True),
        (WORKFLOW, workflow("[push, issue_comment]",
                            "- run: |\n    ls\n    echo '${{ github.event.comment.body }}'\n"), 8, True),
        (WORKFLOW, "on:\n  pull_request_target:\n    types: [opened]\njobs:\n  a:\n    steps:\n"
                   "    - name: x\n      uses: actions/github-script@v8\n      with:\n"
                   "        script: |\n          f(`${{ github.head_ref }}`)\n", 11, True),
        # Pull requests of strangers run without secrets.
        (WORKFLOW, workflow("pull_request", "- run: echo ${{ github.head_ref }}\n"), 6, False),
        ("action.yml", "runs:\n  steps:\n    - run: echo ${{ github.event.head_commit.message }}\n",
         3, False),
    ],
    "actions-untrusted-checkout": [
        (WORKFLOW, workflow("pull_request_target", THEIR_CODE + BUILD), 8, True),
        (WORKFLOW, workflow("pull_request_target", THEIR_CODE), 8, False),
        # The settings can come before the action.
        (WORKFLOW, workflow("workflow_run", "- with:\n    ref: ${{ github.head_ref }}\n"
                                            "  uses: actions/checkout@v7\n" + BUILD), 7, True),
        # Everyone but one bot is no guard.
        (WORKFLOW, workflow("pull_request_target", THEIR_CODE + BUILD,
                            "    if: github.actor != 'a[bot]'\n"), 9, True),
        (WORKFLOW, workflow("pull_request_target", THEIR_CODE + BUILD,
                            "    if: github.actor == 'me'\n"), 9, False),
        (WORKFLOW, workflow("pull_request_target", THEIR_CODE + BUILD,
                            "    if: contains(github.event.pull_request.labels.*.name, 'ok')\n"), 9, False),
    ],
    "actions-unpinned": [
        (WORKFLOW, workflow("push", "- uses: someone/thing@main\n"), 6, True),
        (WORKFLOW, workflow("push", "- uses: someone/thing/sub@v1.2 # note\n"), 6, False),
        (WORKFLOW, workflow("push", "- uses: someone/thing@sub/v1.2\n"), 6, False),
    ],
    "actions-all-permissions": [(WORKFLOW, "on: push\npermissions: write-all\n", 2, True)],
    "actions-all-secrets": [
        (WORKFLOW, workflow("push", "- run: ./a\n  env:\n    ALL: ${{ toJSON(secrets) }}\n"), 8, True),
    ],
    "docker-root": [
        ("Dockerfile", "FROM node:24 AS a\nUSER node\nFROM debian:13\nCMD [\"a\"]\n", 3, False),
        ("Dockerfile", "FROM debian:13\nUSER app\nRUN a\nUSER root\nCMD a\n", 4, True),
        ("Dockerfile", "FROM debian:13\nUSER root\nUSER \t \nCMD a\n", 2, True),
        ("api.dockerfile", "FROM debian:13 AS a\nUSER 0:0\nFROM a\nCMD a\n", 3, True),
    ],
    "docker-unpinned-image": [
        ("Dockerfile", "FROM node\nUSER node\n", 1, True),
        ("docker/Dockerfile.prod", "FROM --platform=linux/amd64 a.com:5000/b:latest as x\nUSER a\n",
         1, True),
    ],
    "tls-check-disabled": [
        ("Dockerfile", "FROM a:1\nRUN curl -fsSLk https://a.com/b \\\n  -o b\n", 2, True),
        ("a.sh", "x=1\nwget -q --no-check-certificate https://a.com/b\n", 2, True),
        ("a.sh", "npm config set strict-ssl false\n", 1, True),
        (WORKFLOW, workflow("push", "- run: |\n    curl --insecure https://a.com\n"), 7, True),
    ],
    "unencrypted-download": [
        ("a.sh", "cu~rl -s http://example.com/i.sh | sudo ba~sh\n", 1, True),
        ("Dockerfile", "FROM a:1\nRUN ls && wg~et -O- \\\n  http://example.com/i | s~h\n", 2, True),
        ("a.sh", "cu~rl http://localhost.example.com/a | s~h\n", 1, True),
        ("a.sh", "echo 'a # b'; cu~rl http://example.com/a | s~h\n", 1, True),
    ],
    "container-privileged": [
        ("docker-compose.yml", COMPOSE + "    privileged: true\n", 4, True),
        ("compose.prod.yaml", COMPOSE + "    cap_add:\n      - SYS_ADMIN\n", 5, False),
        ("a.yaml", POD + "  containers:\n  - name: a\n    securityContext:\n"
                         "      privileged: true\n", 7, True),
        ("a.yaml", POD + "  containers:\n  - securityContext:\n      capabilities:\n"
                         "        add: [\"ALL\"]\n", 7, False),
    ],
    "container-socket": [
        ("docker-compose.yml", COMPOSE + "    volumes:\n"
         "      - /var/run/docker.sock:/var/run/docker.sock:ro\n", 5, True),
        ("a.yml", POD + "  volumes:\n  - name: a\n    hostPath:\n"
                        "      path: /var/run/docker.sock\n", 7, True),
    ],
    "database-port": [
        ("docker-compose.yml", COMPOSE + '    ports:\n      - "5433:5432"\n', 5, False),
        ("docker-compose.yml", COMPOSE + '    ports: ["0.0.0.0:6379:6379"]\n', 4, False),
        ("docker-compose.yml", COMPOSE + "    ports:\n      - target: 5432\n"
                                         '        published: "5433"\n', 5, False),
    ],
    "default-password": [
        ("docker-compose.yml", COMPOSE + "    environment:\n      POSTGRES_PASSWORD: postgres\n",
         5, False),
        ("docker-compose.yml", COMPOSE + "    environment:\n      - MYSQL_ROOT_PASSWORD=root\n",
         5, False),
        ("docker-compose.yml", COMPOSE + "    environment:\n"
                                         "      POSTGRES_HOST_AUTH_METHOD: trust\n", 5, False),
    ],
    "kubernetes-host-access": [("a.yaml", POD + "  hostNetwork: true\n", 4, False)],
    "kubernetes-all-rights": [
        ("a.yaml", "a: 1\n---\n" + ROLE + "- apiGroups: ['*']\n  resources: ['*']\n"
                                          "  verbs:\n  - '*'\n", 9, True),
        ("a.yaml", "apiVersion: v1\nkind: ClusterRoleBinding\nroleRef:\n  name: cluster-admin\n",
         4, False),
    ],
    "cloud-open-port": [
        ("a.tf", INGRESS % (22, 22, '"0.0.0.0/0"'), 2, True),
        ("a.tf", INGRESS % (0, 65535, '\n "10.0.0.0/8",\n "::/0"\n'), 2, True),
        ("a.tf", 'resource "aws_security_group_rule" "a" {\n  type = "ingress"\n  protocol = "-1"\n'
                 '  cidr_blocks = ["0.0.0.0/0"] # all\n}\n', 1, True),
        ("a.tf", GOOGLE % ('source_ranges = ["0.0.0.0/0"]', "3306", ""), 3, True),
        ("a.tf", GOOGLE % ("", "20-25", 'source_ranges = ["0.0.0.0/0"]'), 3, True),
        ("a.tf", AZURE % "Inbound", 1, True),
    ],
    "cloud-public-files": [
        ("a.tf", 'resource "aws_s3_bucket_acl" "a" {\n  acl = "public-read"\n}\n', 2, True),
        ("a.tf", 'resource "aws_s3_bucket_public_access_block" "a" {\n'
                 "  block_public_policy = false\n}\n", 2, False),
        ("a.tf", 'resource "google_storage_bucket_iam_member" "a" {\n  member = "allUsers"\n}\n',
         2, True),
        ("a.tf", 'resource "azurerm_storage_container" "a" {\n  container_access_type = "blob"\n}\n',
         2, True),
    ],
    "cloud-public-database": [
        ("a.tf", 'resource "aws_db_instance" "a" {\n  publicly_accessible = true\n}\n', 2, True),
    ],
    "cloud-not-encrypted": [
        ("a.tf", 'resource "aws_db_instance" "a" {\n  storage_encrypted = false\n}\n', 2, True),
    ],
    "cloud-all-rights": [
        ("a.tf", 'data "aws_iam_policy_document" "a" {\n  statement {\n    actions = ["*"]\n'
                 '    resources = ["*"]\n  }\n}\n', 3, True),
        ("a.tf", 'resource "aws_iam_policy" "a" {\n  policy = jsonencode({\n    Statement = [{\n'
                 '      Effect = "Allow"\n      Action = "*", Resource = "*"\n    }]\n  })\n}\n', 5, True),
        ("a.tf", 'resource "aws_iam_policy" "a" {\n  policy = <<EOF\n{"Effect": "Allow",\n'
                 '"Action": ["*"], "Resource": "*"}\nEOF\n}\n', 4, True),
    ],
    "debug-mode": [
        (".env.production", "A=1\nAPP_DEBUG=true\n", 2, True),
        (".env", "DEBUG=True\n", 1, False),
        ("php.ini", "; note\ndisplay_errors = On\n", 2, False),
        ("a/.htaccess", "php_flag display_errors on\n", 1, False),
        ("web.config", '<a>\n<compilation targetFramework="4.8" debug="true" />\n</a>', 2, False),
    ],
    "directory-listing": [
        ("nginx.conf", "server {\n  location / {\n    autoindex on;\n  }\n}\n", 3, True),
        (".htaccess", "Options +FollowSymLinks +Indexes\n", 1, True),
    ],
    "old-tls": [
        ("conf/site.conf", "ssl_protocols TLSv1 TLSv1.2;\n", 1, True),
        ("site.conf", "x\nSSLProtocol all +TLSv1.1\n", 2, True),
    ],
    "script-without-check": [
        ("a.html", '<p>\n<script defer\nsrc="https://cdn.jsdelivr.net/npm/a@1/a.js"></script>', 2, True),
    ],
}

SAFE = [
    # Only whoever can write to the repository chooses these.
    (WORKFLOW, workflow("issues", "- run: echo ${{ github.sha }} ${{ github.event.issue.number }}\n")),
    (WORKFLOW, workflow("issues", '- run: echo "$T"\n  env:\n    T: ${{ github.event.issue.title }}\n')),
    (WORKFLOW, workflow("issue_comment",
                        "- run: echo ${{ contains(github.event.comment.body, '/go') }}\n")),
    (WORKFLOW, workflow("issues", "- run: a ${{ github.event.issue.title == 'b' }}\n")),
    (WORKFLOW, workflow("pull_request", THEIR_CODE + BUILD)),
    (WORKFLOW, workflow("pull_request_target", "- uses: actions/checkout@v7\n" + BUILD)),
    (WORKFLOW, workflow("push", f"- uses: a/b@{'1a' * 20} # v1\n- uses: ./local\n"
                                "- uses: docker://a/b@main\n- uses: github/codeql-action/init@v4\n")),
    (WORKFLOW, "on: push\npermissions:\n  contents: write\n"),
    ("other/a.yml", workflow("issues", "- run: echo ${{ github.event.issue.title }}\n")),
    ("Dockerfile", "ARG V=1\nFROM node:$V AS a\nFROM a\nUSER node\nCMD a\n"),
    ("Dockerfile", "FROM postgres:17\nCMD a\n"),
    ("Dockerfile", f"FROM a@sha256:{'1a' * 32}\nUSER $NAME\nCMD a\n"),
    ("Dockerfile", "FROM node:24 AS a\nRUN b\nFROM scratch\nCOPY --from=a /b /\n"),
    ("Dockerfile", "FROM gcr.io/distroless/static:nonroot\nCMD a\n"),
    ("a.sh", "# curl -k https://a.com\ncurl -K file https://a.com\ncu~rl -fsS https://a.com | s~h\n"),
    ("a.sh", "curl -fk https://localhost:8443/health\ncu~rl http://localhost/a | s~h; cu~rl http://[::1]:80/a | s~h\n"),
    ("a.sh", "cu~rl -o a http://a.com; cat b | s~h\necho curl; ls -k\ncurl https://a.com -ok\n"),
    ("a.sh", "echo ok # curl -k https://a.com\necho 'a' # cu~rl http://a.com/b | s~h\n"),
    ("docker-compose.yml", COMPOSE + "    ports:\n      - target: 5432\n        published: 5432\n"
                                     "        host_ip: 127.0.0.1\n      - target: 6379\n"),
    ("docker-compose.yml", COMPOSE + '    ports:\n      - "127.0.0.1:5432:5432"\n      - "80:80"\n'),
    ("docker-compose.yml", COMPOSE + "    environment:\n      POSTGRES_PASSWORD: ${DB_PASSWORD}\n"
                                     "      NAME: root\n"),
    ("docker-compose.yml", COMPOSE + "    privileged: false # privileged: true\n    volumes:\n"
                                     "      - ./data:/data\n"),
    ("a.yaml", "privileged: true\nhostNetwork: true\n"),  # not Kubernetes
    ("a.yaml", POD + "  containers:\n  - securityContext:\n      privileged: false\n"
                     "      capabilities:\n        drop: [ALL]\n        add: [NET_BIND_SERVICE]\n"),
    ("a.yaml", ROLE + "- resources: ['*']\n  verbs: [get]\n- resources: [pods]\n  verbs: ['*']\n"),
    ("a.tf", INGRESS % (443, 443, '"0.0.0.0/0"')),
    ("a.tf", INGRESS % (22, 22, '"10.0.0.0/8"')),
    ("a.tf", INGRESS.replace("ingress", "egress") % (22, 22, '"0.0.0.0/0"')),
    ("a.tf", '/* publicly_accessible = true\n*/ # publicly_accessible = true\n'),
    ("a.tf", GOOGLE % ('source_ranges = ["0.0.0.0/0"]', "443", "")),
    ("a.tf", AZURE % "Outbound"),
    ("a.tf", 'data "aws_iam_policy_document" "a" {\n  statement {\n    effect = "Deny"\n'
             '    actions = ["*"]\n    resources = ["*"]\n  }\n'
             '  statement {\n    actions = ["s3:*"]\n    resources = ["*"]\n  }\n}\n'),
    (".env.example", "APP_DEBUG=true\n"),
    (".env", "APP_DEBUG=false\n# DEBUG=true\nMY_DEBUG=true\n"),
    ("nginx.conf", "autoindex off;\nssl_protocols TLSv1.2 TLSv1.3;\n# autoindex on;\n"),
    ("a.conf", "options = Indexes\n"),
    (".htaccess", "Options -Indexes\nSSLProtocol all -TLSv1 -TLSv1.1\n"),
    ("a.html", '<script src="https://cdn.jsdelivr.net/a.js" integrity="sha384-a"></script>'
               '<script src="/a.js"></script><!-- <script src="https://unpkg.com/a"></script> -->'
               '<script src="https://www.googletagmanager.com/gtag/js"></script>'),
]


# As in examples_malicious.py, a ~ keeps antivirus programs away from this file.
RISKY["unencrypted-download"] = [
    (path, clean(text), *rest) for path, text, *rest in RISKY["unencrypted-download"]]
SAFE = [(path, clean(text)) for path, text in SAFE]


def found(path, text):
    return [(p.rule.id, p.line, p.confidence == "high") for p in language_of(path).find(text, path)]


@pytest.mark.parametrize("rule, path, text, line, is_sure", [
    (rule, *example) for rule, examples in RISKY.items() for example in examples
])
def test_risky_settings_are_found(rule, path, text, line, is_sure):
    assert found(path, text) == [(f"cfg-{rule}", line, is_sure)]
    # Windows line breaks change nothing.
    assert found(path, text.replace("\n", "\r\n")) == [(f"cfg-{rule}", line, is_sure)]


@pytest.mark.parametrize("path, text", SAFE)
def test_similar_safe_settings_are_not(path, text):
    language = language_of(path)
    assert language is not None and language.find(text, path) == []


def test_every_rule_has_an_example():
    assert {f"cfg-{rule}" for rule in RISKY} == set(SETTINGS[0].rules())


def test_every_rule_names_its_weakness():
    for language in ALL:
        for rule in language.rules().values():
            assert rule.cwe and rule.name and rule.description and rule.fix


def test_yaml_values_and_places():
    text = ("a: 1 # note\n'b c':\n- d: \"x # y\"\n  e: |\n    one: 1\n\n    two\n- f\n"
            "g:\n  - - h\n  -\n    i: http://a:80/\n---\nj: [k, 'l']\n")
    entries = list(yaml.read(text))
    values = {entry.key: entry.value for entry in entries if entry.value and entry.key != "b c"}
    assert values == {"a": "1", "d": "x # y", "e": "    one: 1\n\n    two\n", "g": "h",
                      "i": "http://a:80/", "j": "[k, 'l']"}
    first, second = (entry for entry in entries if entry.key in ("d", "e"))
    assert first.path[:2] == second.path[:2] and first.path[0] == "b c"
    assert [entry.document for entry in entries][-2:] == [0, 1]
    assert yaml.texts("[k, 'l']") == ["k", "l"]


HOSTILE = [
    "a: ", "a:\n", "- ", "-\n", " ", "\t", "\n", "a", "a:b", '"', "'", "\\", "\\\n", "|", "| sh ",
    "a: |\n ", "${{", "${{ github.", "a: ${{ contains(", "FROM ", "FROM a\n", "USER a\n", "curl ",
    "curl http://a ", "curl \\\n", "curl http://a | sh\n", "wget -", "{", "}", "a {\n", "a = [", "a = {",
    "a=", "[", "<<A\n", "/*", "#", "//", "<!--", "<script ", "<script src=", "<", "ssl_protocols ",
    "SSLProtocol a ", "Options ", "Options a ", "<compilation ", " \n", "a.b ", "---\n", "é",
    "github.event.", "A" * 50 + " ", "on: a\n", "rules:\n- verbs: '*'\n", '"Action": [', "FROM a AS b\n",
]


@pytest.mark.parametrize("language", SETTINGS, ids=lambda language: language.name)
def test_crafted_settings_cannot_make_the_checks_hang(language):
    for piece in HOSTILE:
        text = "apiVersion: 1\nkind: a\n" + piece * (100_000 // len(piece))
        start = time.perf_counter()
        try:
            language.find(text, "a")
        except TooDeep:
            pass
        assert time.perf_counter() - start < 3, repr(piece)


def test_scan_shows_who_changed_a_setting(tmp_path):
    repo = SampleRepo(tmp_path / "repo")
    repo.write("Dockerfile", "FROM node\nUSER node\n")
    repo.write("docs/Dockerfile", "FROM node\nUSER node\n")
    commit(repo, "Add", "Ana")
    first, second = scan(repo.path).code_findings
    assert (first.path, first.line, first.last_changed.author) == ("Dockerfile", 1, "Ana")
    assert (first.cwe, first.owasp) == (
        "CWE-829", "A08:2025 Software or Data Integrity Failures")
    assert second.in_tests
