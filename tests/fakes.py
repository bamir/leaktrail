"""Fake secrets, built while the tests run.

No complete key may appear in this repository, so each value is put together
from a prefix and made-up characters. The same seed always gives the same value.
"""

import base64
import random
import string

LOWER_HEX = "0123456789abcdef"
LETTERS = string.ascii_letters
ALPHANUMERIC = string.ascii_letters + string.digits
URL_SAFE = ALPHANUMERIC + "_-"
BASE64 = ALPHANUMERIC + "+/"
BASE32 = string.ascii_uppercase + "234567"
LOWER = string.ascii_lowercase + string.digits
BECH32 = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"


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


def uuid(seed: str = "") -> str:
    return "-".join(chars(LOWER_HEX, n, f"{seed}{i}") for i, n in enumerate((8, 4, 4, 4, 12)))


def encoded_pem(label: str) -> str:
    return base64.b64encode(pem(label, "encoded").encode()).decode()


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
        "aws-bedrock-api-key": [bare("ABSK" + chars(BASE64, 128))],
        "google-oauth-refresh-token": [bare("1//" + "0" + chars(URL_SAFE, 98))],
        "azure-devops-token": [
            bare(chars(ALPHANUMERIC, 76) + "AZ" + "DO" + chars(ALPHANUMERIC, 4))
        ],
        "azure-shared-access-key": [
            inside("SharedAccessKeyName=Root;SharedAccessKey=", chars(BASE64, 43) + "=")
        ],
        "atlassian-token": [
            bare("ATATT3" + "xFfGF0" + chars(URL_SAFE, 171) + "=" + chars(ALPHANUMERIC, 8)),
            bare("ATBB" + chars(ALPHANUMERIC, 32)),
        ],
        "docker-token": [
            bare("dckr_pat_" + chars(URL_SAFE, 27)),
            bare("dckr_oat_" + chars(URL_SAFE, 32)),
        ],
        "rubygems-api-key": [bare("rubygems_" + chars(LOWER_HEX, 48))],
        "nuget-api-key": [bare("oy2" + chars(LOWER, 43))],
        "crates-io-token": [bare("cio" + chars(ALPHANUMERIC, 32))],
        "jfrog-api-key": [bare("AKCp" + chars(ALPHANUMERIC, 69))],
        "vault-token": [
            bare("hvs." + chars(URL_SAFE, 91)),
            bare("hvb." + chars(URL_SAFE, 150)),
        ],
        "terraform-token": [
            bare(chars(ALPHANUMERIC, 14) + ".atlas" + "v1." + chars(URL_SAFE, 67))
        ],
        "doppler-token": [
            bare("dp.pt." + chars(ALPHANUMERIC, 43)),
            bare("dp.st." + "prod." + chars(ALPHANUMERIC, 43)),
        ],
        "onepassword-service-account-token": [
            bare("ops_" + "eyJ" + chars(ALPHANUMERIC, 400))
        ],
        "age-secret-key": [bare("AGE-SECRET-KEY-" + "1" + chars(BECH32, 58))],
        "openshift-token": [bare("sha256~" + chars(URL_SAFE, 43))],
        "heroku-api-key": [
            bare("HRKU-" + "AA" + chars(URL_SAFE, 58)),
            bare("HRKU-" + uuid("heroku")),
        ],
        "vercel-token": [
            bare("vcp_" + chars(ALPHANUMERIC, 56)),
            bare("vercel_blob_rw_" + chars(ALPHANUMERIC, 16) + "_" + chars(ALPHANUMERIC, 32)),
        ],
        "netlify-token": [bare("nfp_" + chars(ALPHANUMERIC, 36))],
        "fly-token": [
            bare("fo1_" + chars(URL_SAFE, 43)),
            inside('FLY_API_TOKEN="FlyV1 ', "fm2_" + chars(BASE64, 300), '"'),
        ],
        "supabase-key": [
            bare("sb_secret_" + chars(URL_SAFE, 22) + "_" + chars(URL_SAFE, 8)),
            bare("sbp_" + chars(LOWER_HEX, 40)),
        ],
        "planetscale-token": [
            bare("pscale_tkn_" + chars(URL_SAFE, 43)),
            bare("pscale_pw_" + chars(URL_SAFE, 43)),
        ],
        "neon-api-key": [bare("napi_" + chars(LOWER, 64))],
        "databricks-token": [
            bare("dapi" + chars(LOWER_HEX, 32)),
            bare("dapi" + chars(LOWER_HEX, 32, "azure") + "-2"),
        ],
        "pulumi-token": [bare("pul-" + chars(LOWER_HEX, 40))],
        "tailscale-key": [
            bare("tskey-auth-" + chars(ALPHANUMERIC, 17) + "-" + chars(ALPHANUMERIC, 32))
        ],
        "grafana-token": [
            bare("glsa_" + chars(ALPHANUMERIC, 32) + "_" + chars(LOWER_HEX, 8)),
            bare("glc_" + "eyJ" + chars(ALPHANUMERIC, 120)),
        ],
        "sentry-token": [
            bare("sntryu_" + chars(LOWER_HEX, 64)),
            bare("sntrys_" + "eyJ" + chars(ALPHANUMERIC, 120) + "=_" + chars(BASE64, 43)),
        ],
        "newrelic-user-key": [bare("NRAK-" + chars(BASE32, 27))],
        "dynatrace-token": [
            bare("dt0c01." + chars(BASE32, 24) + "." + chars(BASE32, 64))
        ],
        "sonarqube-token": [bare("squ_" + chars(LOWER_HEX, 40))],
        "buildkite-token": [bare("bkua_" + chars(LOWER_HEX, 40))],
        "postman-api-key": [
            bare("PMAK-" + chars(LOWER_HEX, 24) + "-" + chars(LOWER_HEX, 34))
        ],
        "groq-api-key": [bare("gsk_" + chars(ALPHANUMERIC, 52))],
        "xai-api-key": [bare("xai-" + chars(ALPHANUMERIC, 80))],
        "perplexity-api-key": [bare("pplx-" + chars(ALPHANUMERIC, 48))],
        "openrouter-api-key": [bare("sk-or-v1-" + chars(LOWER_HEX, 64))],
        "replicate-token": [bare("r8_" + chars(ALPHANUMERIC, 37))],
        "langsmith-api-key": [
            bare("lsv2_pt_" + chars(LOWER_HEX, 32) + "_" + chars(LOWER_HEX, 10))
        ],
        "pinecone-api-key": [
            bare("pcsk_" + chars(ALPHANUMERIC, 6) + "_" + chars(ALPHANUMERIC, 63))
        ],
        "tavily-api-key": [bare("tvly-dev-" + chars(ALPHANUMERIC, 32))],
        "square-token": [
            bare("sq0csp-" + chars(URL_SAFE, 43)),
            inside("SQUARE_ACCESS_TOKEN=", "EAAA" + chars(URL_SAFE, 60)),
        ],
        "shippo-token": [bare("shippo_" + "live_" + chars(LOWER_HEX, 40))],
        "facebook-access-token": [bare("EAAC" + chars(ALPHANUMERIC, 180))],
        "mailchimp-api-key": [bare(chars(LOWER_HEX, 32) + "-us14")],
        "mailgun-api-key": [bare("key-" + chars(LOWER_HEX, 32))],
        "brevo-api-key": [
            bare("xkeysib-" + chars(LOWER_HEX, 64) + "-" + chars(ALPHANUMERIC, 16))
        ],
        "resend-api-key": [
            bare("re_" + chars(ALPHANUMERIC, 8) + "_" + chars(ALPHANUMERIC, 24))
        ],
        "discord-bot-token": [
            inside(
                "DISCORD_TOKEN=",
                "MT" + chars(ALPHANUMERIC, 24) + "." + chars(ALPHANUMERIC, 6) + "."
                + chars(URL_SAFE, 38),
            )
        ],
        "discord-webhook": [
            inside(
                "https://discord.com/api/webhooks/123456789123456789/", chars(URL_SAFE, 68)
            )
        ],
        "teams-webhook": [
            inside(
                f"https://acme.webhook.office.com/webhookb2/{uuid('a')}@{uuid('b')}"
                "/IncomingWebhook/",
                chars(LOWER_HEX, 32) + "/" + uuid("c"),
            )
        ],
        "notion-token": [
            bare("ntn_" + "12345678912" + chars(ALPHANUMERIC, 35)),
            bare("secret_" + chars(ALPHANUMERIC, 43)),
        ],
        "airtable-token": [
            bare("pat" + chars(ALPHANUMERIC, 14) + "." + chars(LOWER_HEX, 64))
        ],
        "asana-token": [
            bare("2/" + "1207734567891234/1209876543219876:" + chars(LOWER_HEX, 32))
        ],
        "figma-token": [bare("figd_" + chars(URL_SAFE, 40))],
        "linear-token": [bare("lin_api_" + chars(ALPHANUMERIC, 40))],
        "hubspot-token": [bare("pat-na1-" + uuid("hubspot"))],
        "dropbox-token": [bare("sl.u." + chars(URL_SAFE, 900))],
        "contentful-token": [bare("CFPAT-" + chars(URL_SAFE, 43))],
        "posthog-api-key": [bare("phx_" + chars(ALPHANUMERIC, 43))],
        "mapbox-secret-token": [
            bare("sk." + "eyJ" + chars(ALPHANUMERIC, 80) + "." + chars(URL_SAFE, 22))
        ],
        "private-key-base64": [
            inside("  tls.key: ", encoded_pem(label))
            for label in (
                "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY",
                "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK",
            )
        ],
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
        ("options.php", f's:8:"password";s:{len(word)}:"{word}";', word),
        ("dump.sql", f'\\"password\\";s:{len(word)}:\\"{word}\\";', word),
        ("client.ts", f'const password: string = "{word}";', word),
        (".env", f"DB_PASSWORD={word}\n", word),
        ("deploy.yml", f"  password: {word}\n", word),
        ("Web.config", f'connection="Server=db;User Id=sa;Password={word};"', word),
        ("Db.cs", f'var c = "Server=db;Password={word};Timeout=5";', word),
        ("nested.json", f'"{{\\"password\\": \\"{word}\\"}}"', word),
        ("api.py", 'api_key = "' + chars(ALPHANUMERIC, 32) + '"', chars(ALPHANUMERIC, 32)),
        (".env.production", "SECRET_KEY=" + chars(BASE64, 44), chars(BASE64, 44)),
        ("consumer.py", 'consumer_key = "' + chars(ALPHANUMERIC, 32) + '"', chars(ALPHANUMERIC, 32)),
        ("short.yml", f"smtp_pass: {word}\n", word),
        ("words.yml", "  password: " + "correct" + "horse\n", "correct" + "horse"),
        ("run.md", f"docker run -e MYSQL_PASSWORD={word.replace('&', '-')} mysql",
         word.replace("&", "-")),
        ("login.md", f"docker login --password={word.replace('&', '-')} --user=me",
         word.replace("&", "-")),
        ("option.md", f"tool --db-password {word.replace('&', '-')}", word.replace("&", "-")),
        ("link.md", "https://a.b/c?token=" + chars(ALPHANUMERIC, 32) + "&x=1",
         chars(ALPHANUMERIC, 32)),
        ("curl.md", "Authorization: Bearer " + chars(ALPHANUMERIC, 40), chars(ALPHANUMERIC, 40)),
    ]
