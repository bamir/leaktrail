"""Fake secrets, built while the tests run.

No complete key may appear in this repository, so each value is put together
from a prefix and made-up characters. The same seed always gives the same value.
"""

import random
import string

LOWER_HEX = "0123456789abcdef"
LETTERS = string.ascii_letters
ALPHANUMERIC = string.ascii_letters + string.digits
URL_SAFE = ALPHANUMERIC + "_-"
BASE64 = ALPHANUMERIC + "+/"
BASE32 = string.ascii_uppercase + "234567"


def chars(alphabet: str, length: int, seed: str = "") -> str:
    source = random.Random(f"{alphabet}{length}{seed}")
    # Start and end with a letter and a digit, so that every value has both and
    # never ends in a symbol that a pattern could treat as punctuation.
    letters = [c for c in alphabet if c.isalpha()]
    digits = [c for c in alphabet if c.isdigit()] or letters
    middle = "".join(source.choice(alphabet) for _ in range(length - 2))
    return source.choice(letters) + middle + source.choice(digits)


def pem(label: str = "RSA PRIVATE KEY", seed: str = "") -> str:
    body = "\n".join(chars(BASE64, 64, f"{seed}{n}") for n in range(12))
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----"


def jwt_parts() -> str:
    return ".".join(
        ["eyJ" + chars(ALPHANUMERIC, 33), "eyJ" + chars(ALPHANUMERIC, 80),
         chars(URL_SAFE, 43)]
    )


def known_secrets() -> dict[str, list[tuple[str, str]]]:
    """For each rule: (text to scan, the secret that must be found in it)."""

    def bare(secret: str) -> tuple[str, str]:
        return f'client = connect("{secret}")', secret

    def inside(before: str, secret: str, after: str = "") -> tuple[str, str]:
        return before + secret + after, secret

    marker = "T3Blbk" + "FJ"
    key = pem()
    openssh = pem("OPENSSH PRIVATE KEY", "ssh")
    escaped = pem("PRIVATE KEY", "json").replace("\n", "\\n")

    def pem_body(text: str) -> str:
        return text.split("-----")[2]

    return {
        "aws-access-key-id": [
            bare("AKIA" + chars(BASE32, 16)),
            bare("ASIA" + chars(BASE32, 16)),
        ],
        "aws-secret-access-key": [
            inside("aws_secret_access_key = ", chars(BASE64, 40)),
            inside('"SecretAccessKey": "', chars(BASE64, 40, "json"), '"'),
        ],
        "google-api-key": [
            bare("AIza" + chars(URL_SAFE, 35)),
            bare("AQ." + "Ab" + chars(URL_SAFE, 48)),
        ],
        "google-oauth-client-secret": [bare("GOCSPX-" + chars(URL_SAFE, 28))],
        "azure-client-secret": [
            bare(chars(ALPHANUMERIC, 3) + "8Q~" + chars(ALPHANUMERIC, 34))
        ],
        "azure-storage-key": [
            inside("AccountName=demo;AccountKey=", chars(BASE64, 86) + "==", ";")
        ],
        "github-token": [
            *(bare(f"gh{kind}_" + chars(ALPHANUMERIC, 36)) for kind in "pousr"),
            bare("ghs_" + "123456_" + jwt_parts()),
        ],
        "github-fine-grained-token": [
            bare("github_pat_" + chars(ALPHANUMERIC, 22) + "_" + chars(ALPHANUMERIC, 59))
        ],
        "gitlab-token": [
            bare("glpat-" + chars(URL_SAFE, 20)),
            bare("glpat-" + chars(URL_SAFE, 40) + ".01.0z1ab2cd3"),
            bare("glrt-" + chars(URL_SAFE, 20)),
        ],
        "slack-token": [
            bare("xoxb-" + "123412341234-567856785678-" + chars(ALPHANUMERIC, 24)),
            bare("xapp-" + "1-A0123ABCDEF-567856785678-" + chars(LOWER_HEX, 64)),
        ],
        "slack-webhook": [
            inside(
                "https://hooks.slack.com/services/",
                "T" + chars(BASE32, 9) + "/B" + chars(BASE32, 9) + "/"
                + chars(ALPHANUMERIC, 24),
            )
        ],
        "stripe-live-key": [
            bare("sk_" + "live_" + chars(ALPHANUMERIC, 24)),
            bare("rk_" + "live_" + chars(ALPHANUMERIC, 99)),
            bare("sk_org_" + "live_" + chars(ALPHANUMERIC, 40)),
        ],
        "stripe-test-key": [bare("sk_" + "test_" + chars(ALPHANUMERIC, 24))],
        "webhook-signing-secret": [bare("whsec_" + chars(ALPHANUMERIC, 32))],
        "openai-api-key": [
            bare("sk-proj-" + chars(URL_SAFE, 74) + marker + chars(URL_SAFE, 74)),
            bare("sk-" + chars(ALPHANUMERIC, 20) + marker + chars(ALPHANUMERIC, 20)),
        ],
        "anthropic-api-key": [bare("sk-ant-" + "api03-" + chars(URL_SAFE, 93) + "AA")],
        "huggingface-token": [bare("hf_" + chars(LETTERS, 34))],
        "npm-token": [
            inside("//registry.npmjs.org/:_authToken=", "npm_" + chars(ALPHANUMERIC, 36))
        ],
        "pypi-token": [
            bare("pypi-" + "AgEIcHlwaS5vcmc" + chars(URL_SAFE, 120))
        ],
        "sendgrid-api-key": [
            bare("SG." + chars(URL_SAFE, 22) + "." + chars(URL_SAFE, 43))
        ],
        "twilio-auth-token": [inside("TWILIO_AUTH_TOKEN=", chars(LOWER_HEX, 32))],
        "shopify-token": [
            bare(f"shp{kind}_" + chars(LOWER_HEX, 32)) for kind in ("at", "ss")
        ],
        "digitalocean-token": [bare("dop_v1_" + chars(LOWER_HEX, 64))],
        "cloudflare-api-token": [bare("cfut_" + chars(ALPHANUMERIC, 48))],
        "telegram-bot-token": [bare("1234567891:" + "AA" + chars(URL_SAFE, 33))],
        "private-key": [
            (key, pem_body(key)),
            (openssh, pem_body(openssh)),
            (f'"private_key": "{escaped}"', pem_body(escaped)),
        ],
        "json-web-token": [inside("Authorization: Bearer ", jwt_parts())],
        "password-in-url": [
            inside("postgresql://app:", chars(ALPHANUMERIC, 14), "@db.internal/app")
        ],
    }


def generic_secrets() -> list[tuple[str, str, str]]:
    """Likely passwords: (file name, text to scan, the secret)."""
    word = "Tr0ub4" + "dor&3"
    return [
        ("settings.py", f'DB_PASSWORD = "{word}"', word),
        ("app.js", f"const config = {{ password: '{word}' }};", word),
        ("config.json", f'{{"smtpPassword": "{word}"}}', word),
        ("client.ts", f'const password: string = "{word}";', word),
        (".env", f"DB_PASSWORD={word}\n", word),
        ("deploy.yml", f"  password: {word}\n", word),
        ("Web.config", f'connection="Server=db;User Id=sa;Password={word};"', word),
        ("Db.cs", f'var c = "Server=db;Password={word};Timeout=5";', word),
        ("nested.json", f'"{{\\"password\\": \\"{word}\\"}}"', word),
        ("api.py", 'api_key = "' + chars(ALPHANUMERIC, 32) + '"', chars(ALPHANUMERIC, 32)),
        (".env.production", "SECRET_KEY=" + chars(BASE64, 44), chars(BASE64, 44)),
    ]
