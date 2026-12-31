import base64
import subprocess
import time

import pytest

import fakes
from leaktrail.detectors import Detector, filters, generic
from leaktrail.detectors.rules import RuleError, load_rules, parse_rules

DETECTOR = Detector()
RULES = {rule.id: rule for rule in load_rules()}
KNOWN = [
    pytest.param(rule_id, text, secret, id=f"{rule_id}-{number}")
    for rule_id, examples in fakes.known_secrets().items()
    for number, (text, secret) in enumerate(examples)
]


def found(text, path="file.txt"):
    return [(match.rule.id, match.secret) for match in DETECTOR.find(text, path)]


def test_every_rule_has_an_example():
    assert set(fakes.known_secrets()) == set(RULES)


@pytest.mark.parametrize("rule_id, text, secret", KNOWN)
def test_known_secret_is_found(rule_id, text, secret):
    assert found(text) == [(rule_id, secret)]


@pytest.mark.parametrize("rule_id, text, secret", KNOWN)
def test_similar_value_is_not_found(rule_id, text, secret):
    # Too short to be a real key, or in the wrong alphabet.
    if rule_id == "password-in-url":
        similar = text.replace(":" + secret, "")
    elif rule_id == "private-key":
        similar = text.replace("PRIVATE", "PUBLIC")
    else:
        similar = text.replace(secret, secret[: min(len(secret) // 6, 60)])
    assert similar != text
    assert rule_id not in [match_id for match_id, _ in found(similar)]


@pytest.mark.parametrize(
    "text",
    [
        # A certificate is public. Only its first characters are those of a key.
        "tls.crt: " + fakes.encoded_pem("CERTIFICATE"),
        "key: " + fakes.encoded_pem("PUBLIC KEY"),
        # Lines of encoded files can start like a token by chance.
        "  EAAA" + fakes.chars(fakes.ALPHANUMERIC, 60),
        "EAAC" + fakes.chars(fakes.ALPHANUMERIC, 180),
        # Part of a longer value.
        "x = 'A" + "oy2" + fakes.chars(fakes.LOWER, 43) + "'",
        "x = '" + fakes.chars(fakes.ALPHANUMERIC, 90) + "AZ" + "DO" + "ab12'",
        # Names and hashes that start like a token.
        "cio = communicationInterfaceOptionsManager",
        "image@sha256:" + fakes.chars(fakes.LOWER_HEX, 64),
        "class=key-" + fakes.chars(fakes.LOWER_HEX, 12),
        "https://discord.com/api/webhooks/123456789123456789/messages",
        "re_compile_pattern_" + "with_a_long_name",
        "hvs.get_all_of_the_values_in_this_list",
        "pat-na1-region-name",
    ],
)
def test_value_that_starts_like_a_token_is_not_found(text):
    assert found(text) == []


def test_a_real_openssh_key_is_found(tmp_path):
    # Real keys contain long runs of "A", which must not count as a placeholder.
    key = tmp_path / "id"
    try:
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True
        )
    except FileNotFoundError:
        pytest.skip("ssh-keygen is not installed")
    assert [rule_id for rule_id, _ in found(key.read_text())] == ["private-key"]


def test_long_key_is_not_dropped_for_looking_like_a_placeholder():
    text = fakes.pem()
    unlucky = text[:200] + "xxxx" + text[204:]
    assert [rule_id for rule_id, _ in found(unlucky)] == ["private-key"]
    shortened = text[:200] + "..." + text[203:]
    assert found(shortened) == []


@pytest.mark.parametrize("name, text, secret", fakes.generic_secrets())
def test_likely_password_is_found(name, text, secret):
    assert found(text, name) == [("generic-secret", secret)]


@pytest.mark.parametrize(
    "text",
    [
        'password = "changeme"',
        'password = "password"',
        'password = "<your-password-1>"',
        'password = "${DB_PASSWORD_1}"',
        'password = "{{ vault_password_1 }}"',
        'password = "$DB_PASSWORD1"',
        'password = "%DB_PASSWORD1%"',
        'password = "process.env.PASSWORD1"',
        'password = "********"',
        'password = "xxxxxxxx1"',
        'password = "newPassword"',
        'password = "Enter 1 password!"',
        'api_key = "your-api-key-1234"',
        'api_key = "YOUR_API_KEY_0001"',
        'api_key = "abcdefghijklmnop1234"',
        'token = "/run/secrets/token1"',
        'token = "https://auth.internal/v2/token"',
        '"js-tokens": "^4.0.0 || ^5.0.0 || ^6.0.0"',
        'parse-passwd: "npm:^1.0.0"',
        '"@octokit/auth-token": "npm:@octokit/auth-token@^2.4.4"',
        "DB_PASSWORD:\n  from_secret: database_password_1\n",
        'git clone "https://$$env:GITHUB_TOKEN_1@github.com/a/b"',
        'password_field = "login-form-2-pwd!"',
        'password = "$user[0]:$user[1]"',
        'password = "input[type=password1]"',
        'password = "anon@ftp.example1"',
        's:8:"password";s:0:"";s:4:"name";s:9:"Tr0ub4dor";',
        "'Password' => '\u0aaa\u0abe\u0ab8\u0ab5\u0ab0\u0acd\u0aa1',",
        'secretName = "prod-database-4f9a1c"',
        "token = '/v1/accounts:resetPassword1'",
        "password = '[Filtered1]'",
        "url = 'postgres://user:pass@host/app'",
        'tokenizer = "cl100k_base_v2_final"',
        'password = get_password("db1")',
        "url = 'postgres://app:${DB_PASS_1}@db/app'",
        "url = 'postgres://app:password@localhost/app'",
        "bypass = 'Tr0ub4dor-3'",
        "password: required\n",
        "password: newpassword\n",
        "docker run -e DB_PASSWORD=$DB_PASSWORD1 mysql",
        "docker run -e DB_PASSWORD=<password-1> mysql",
        "tool --password=changeme --user=me",
        "tool --password-file /run/secrets/db1",
        "PWD=/home/user1/project",
        "https://a.b/c?token=abc&x=1",
        "Uses Bearer authentication-with-a-token",
        "Authorization: Bearer ${ACCESS_TOKEN_1}",
        "Basic authentication is required",
        "Authorization: Basic " + base64.b64encode(b"no colon in this").decode(),
        "Authorization: Basic " + base64.b64encode(b"user:password").decode(),
    ],
)
def test_false_alarm_is_filtered(text):
    assert found(text, "settings.py") == []
    assert found(text, "settings.yml") == []


@pytest.mark.parametrize(
    "before, after",
    [
        ('password: "npm:', '"'),
        ("secret: ", "\n"),
        ("not_from_secret_key: ", "\n"),
        ("https://env:", "@github.com/a/b"),
    ],
)
def test_value_that_only_resembles_a_false_alarm_is_found(before, after):
    value = "Tr0ub4" + "dor-3xyz"
    secrets = [secret for _, secret in found(before + value + after, "ci.yml")]
    assert [secret.removeprefix("npm:") for secret in secrets] == [value]


def test_password_in_a_basic_authorization_header_is_found():
    value = base64.b64encode(b"ana:" + b"Tr0ub4" + b"dor&3").decode()
    assert found(f'headers = {{"Authorization": "Basic {value}"}}') == [
        ("basic-authorization", value)
    ]


def test_a_translated_label_is_not_a_password():
    text = "password: Kennwortfeld\n"
    assert found(text, "config/locales/de.yml") == []
    assert found(text, "config/database.yml") == [("generic-secret", "Kennwort" + "feld")]


def test_code_is_not_mistaken_for_an_unquoted_password():
    assert found("password = user.password1\n", "app.py") == []
    assert found("password: *shared_password1\n", "config.yml") == []


def test_provider_example_key_is_filtered_and_not_reported_as_a_password():
    example = "AKIA" + "IOSFODNN7" + "EXAMPLE"
    secret = "wJalrXUtnFEMI/K7MDENG" + "/bPxRfiCY" + "EXAMPLEKEY"
    assert found(f"id = {example}\naws_secret_access_key = {secret}\n", ".env") == []


def test_specific_rule_wins_over_the_generic_one():
    secret = "ghp_" + fakes.chars(fakes.ALPHANUMERIC, 36)
    assert found(f'token = "{secret}"') == [("github-token", secret)]


def test_matches_are_in_order_when_found_out_of_order():
    late, early = "ab1cd2", "ef3gh4"
    text = f';password={early};\n' * 3 + f'password="{late}"\n' * 3
    assert [secret for _, secret in found(text)] == [early] * 3 + [late] * 3


def test_several_secrets_in_one_file_are_all_found():
    examples = [examples[0] for examples in fakes.known_secrets().values()]
    text = "\n".join(text for text, _ in examples)
    assert sorted(secret for _, secret in found(text)) == sorted(s for _, s in examples)


def test_match_does_not_show_the_secret_when_printed():
    secret = "ghp_" + fakes.chars(fakes.ALPHANUMERIC, 36)
    assert secret not in repr(DETECTOR.find(secret))


@pytest.mark.parametrize(
    "piece",
    sorted({keyword for rule in RULES.values() for keyword in rule.keywords})
    + [
        "-----BEGIN PRIVATE KEY-----",
        "AIza", "AKIA", "eyJ", "eyJaaaaaaaaaaaa.", "SG.a", "AccountKey=", "0Q~",
        "sk-proj-", "sk-proj-" + "a" * 20 + "T3Blbk" + "FJ", "://a:", "a:AA", "1:AA",
        "secret_access_key=", "twilio_token=", "password", "password=", "password ",
        'password="', ";password=", "pypi-AgEIcHlwaS5vcmc", "a", " ", "-", "0",
        "github_pat_", "GOCSPX-", "ghs_1_eyJ", "Basic ", "Bearer ", "Basic YTph ",
        "--password=", "-password ", "?token=a", "DB_PASS=", "pw", "consumer_key",
    ],
)
def test_crafted_text_does_not_hang(piece):
    # Repeating the start of a pattern is the worst case for these rules.
    text = piece * (500_000 // len(piece)) + " password key ://"
    started = time.process_time()
    DETECTOR.find(text, "config.yml")
    assert time.process_time() - started < 10


def test_entropy():
    assert filters.entropy("") == 0
    assert filters.entropy("aaaa") == 0
    assert filters.entropy("abcd") == 2


def test_generic_rule_is_complete():
    assert generic.RULE.id not in RULES
    assert generic.RULE.fix


ACME = """
[[rules]]
id = "acme-api-key"
name = "Acme API key"
pattern = '''\\b(acme_live_[A-Za-z0-9]{32})\\b'''
keywords = ["acme_live_"]
severity = "high"
confidence = "high"
fix = ["Revoke the old key."]
"""


def test_example_from_the_rule_guide_works():
    detector = Detector(parse_rules(ACME))
    fake_key = "acme_live_" + "a1B2" * 8
    assert [m.secret for m in detector.find(f"key: {fake_key}")] == [fake_key]
    assert detector.find(f"key: {fake_key}0") == []


@pytest.mark.parametrize(
    "old, new",
    [
        ('severity = "high"', ""),
        ('severity = "high"', 'severity = "huge"'),
        ('confidence = "high"', 'confidence = "certain"'),
        ('name = "Acme API key"', 'name = "Acme"\ntypo = 1'),
        ("(acme_live_[A-Za-z0-9]{32})", "acme"),
        ("(acme_live_[A-Za-z0-9]{32})", "(acme"),
        ('["acme_live_"]', "[]"),
    ],
)
def test_invalid_rule_is_rejected(old, new):
    with pytest.raises(RuleError):
        parse_rules(ACME.replace(old, new))


def test_duplicate_rule_is_rejected():
    with pytest.raises(RuleError):
        parse_rules(ACME + ACME)
