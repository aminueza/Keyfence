import pytest

import base64
import hashlib
import time
import json
import re

from keyfence.detectors import (
    BUILTIN_RULES, Finding, ScanConfig, ScanReport, _scan_rules, scan, scan_report,
    shannon_entropy,
    string_value_spans,
)
from keyfence.ignore import IgnoreList
from keyfence.rules import load_rules
from keyfence.vault import Vault

from fakes import ADOBE_SECRET, fake, SLACK_TOKEN, SLACK_WEBHOOK, STRIPE_KEY, TWILIO_KEY

NO_ENTROPY = ScanConfig(entropy_enabled=False)


@pytest.mark.parametrize("kind,text", [
    ("aws-access-key-id", "config: AKIAIOSFODNN7EXAMPLE region us-east-1"),
    ("openai-api-key", "OPENAI_API_KEY=sk-proj-Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv"),
    ("anthropic-api-key", "usa sk-ant-api03-xYz123AbC456dEf789GhI012jKl345MnO"),
    ("github-token", "token: ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
    ("gitlab-token", "glpat-AbCdEfGhIj-KlMnOpQrSt"),
    ("slack-token", SLACK_TOKEN),
    ("google-api-key", "key=AIzaSyA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1v"),
    ("stripe-key", STRIPE_KEY),
    ("twilio-key", TWILIO_KEY),
    ("huggingface-token", "hf_AbCdEfGhIjKlMnOpQrStUvWxYz012345"),
    ("jwt", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dQw4w9WgXcQdQw4w9WgXcQ"),
    ("slack-webhook", SLACK_WEBHOOK),
])
def test_builtin_patterns(kind, text):
    findings = scan(text, config=NO_ENTROPY)
    assert any(f.kind == kind for f in findings), f"{kind} not detected in: {text}"


def test_pem_private_key():
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEpAIBAAKCAQEA7fakefakefake\nmorefakecontent\n"
        "-----END RSA PRIVATE KEY-----"
    )
    findings = scan(f"here: {pem}", config=NO_ENTROPY)
    assert any(f.kind == "pem-private-key" for f in findings)


def test_generic_assignment():
    findings = scan(
        'DB_PASSWORD="hunter2hunter2!" and api_key: minhaChaveSuperSecreta123',
        config=NO_ENTROPY)
    assert [f.kind for f in findings].count("generic-assignment") == 2


def test_generic_assignment_bare_token():
    findings = scan("token: minhaChaveSuperSecreta123", config=NO_ENTROPY)
    assert [f.kind for f in findings] == ["generic-assignment"]


def test_generic_assignment_ignores_placeholders():
    findings = scan(
        "password=changeme\napi_key=${MY_KEY}\nsecret: <your-secret-here>\ntoken=YOUR_TOKEN_HERE",
        config=NO_ENTROPY)
    assert findings == []


@pytest.mark.parametrize("text", [
    "if api_key:\n    headers['Authorization'] = value",
    "if token:\n    continue",
    "if not password:\n    raise_error = True",
])
def test_generic_assignment_does_not_cross_line_boundaries(text):
    assert scan(text, config=NO_ENTROPY) == []


def test_url_query_secret_detected():
    text = "GET https://api.example.com/v1?key=Zq8xK2mP9vL4nR7tW3yB6cF1dH5j&x=1"
    findings = scan(text, config=NO_ENTROPY)
    assert [f.kind for f in findings] == ["url-query-secret"]
    assert findings[0].value == "Zq8xK2mP9vL4nR7tW3yB6cF1dH5j"


def test_url_query_token_detected():
    text = "https://x.com/a?token=AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    findings = scan(text, config=NO_ENTROPY)
    assert len(findings) == 1
    assert findings[0].value == "AbCdEfGhIjKlMnOpQrStUvWxYz012345"


@pytest.mark.parametrize("text,size", [
    ("a-" * 8192, 16384),
    ("-a" * 8192, 16384),
    ("a-b" * 5462, 16384),
    ("&" + "atoken" * 21846, 131072),
    ("?" + "key." * 32768, 131072),
    ("x" + "&a-token" * 2048, 16384),
    ("-----BEGIN PRIVATE KEY-----" * 4855, 131072),
], ids=["a-", "-a", "a-b", "&atoken", "?key.", "&a-token", "BEGIN"])
def test_scan_time_is_linear_in_hyphenated_and_keyword_heavy_text(text, size):
    assert len(text) >= size
    started = time.perf_counter()
    report = scan_report(text, config=NO_ENTROPY)
    assert time.perf_counter() - started < 1.0
    assert report.findings == []


def pem_body(seed: int, size: int = 1190) -> str:
    import random
    import textwrap
    return "\n".join(textwrap.wrap(base64.b64encode(random.Random(seed).randbytes(size)).decode(), 64))


def test_pem_body_is_random_bytes():
    assert shannon_entropy(pem_body(1).replace("\n", "")) > 5.5
    assert pem_body(1) != pem_body(2)


def test_pem_block_wins_over_an_earlier_gitleaks_private_key_match():
    first, second = pem_body(3), pem_body(4)
    text = (
        "-----BEGIN CERTIFICATE----------BEGIN PRIVATE KEY-----\n" + first + "\n"
        "-----BEGIN PRIVATE KEY-----\n" + second + "\n-----END PRIVATE KEY-----\n"
    )
    findings = scan(text, config=ScanConfig(entropy_enabled=False, rules=load_rules()))
    assert [f.kind for f in findings] == ["pem-private-key"]
    for line in (first + "\n" + second).split("\n"):
        at = text.index(line)
        assert any(f.start <= at and f.end >= at + len(line) for f in findings), line


def test_pem_block_starts_at_the_first_unterminated_begin_header():
    text = (
        "-----BEGIN PRIVATE KEY-----\n" + pem_body(1) + "\n"
        "-----BEGIN PRIVATE KEY-----\nMIIEpAIBAAKCAQEAdecoy\n-----END PRIVATE KEY-----\n"
    )
    findings = scan(text, config=NO_ENTROPY)
    assert [(f.kind, f.start, f.end) for f in findings] == [("pem-private-key", 0, len(text) - 1)]
    assert findings[0].value == text[:-1]


def test_pem_headers_are_paired_the_way_the_old_pattern_paired_them():
    begin, end = "-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----"
    assert scan(f"{begin}{end}", config=NO_ENTROPY) == []
    assert [f.value for f in scan(f"{begin}x{end}", config=NO_ENTROPY)] == [f"{begin}x{end}"]
    assert scan(f"{end}\nabc\n{begin}", config=NO_ENTROPY) == []
    two = f"{begin}\nabc\n{end}\n{begin}\ndef\n{end}"
    assert [f.start for f in scan(two, config=NO_ENTROPY)] == [0, two.rindex(begin)]
    with_certificate = f"{begin}\n-----END CERTIFICATE-----\nabc\n{end}"
    assert [f.value for f in scan(with_certificate, config=NO_ENTROPY)] == [with_certificate]


def test_pem_scan_with_gitleaks_rules_keeps_the_builtin_kind():
    cfg = ScanConfig(entropy_enabled=False, rules=load_rules())
    text = "-----BEGIN RSA PRIVATE KEY-----\n" + pem_body(2) + "\n-----END RSA PRIVATE KEY-----"
    assert [(f.kind, f.start, f.end) for f in scan(text, config=cfg)] == [("pem-private-key", 0, len(text))]


@pytest.mark.parametrize("text", [
    "MY-API-KEY=Zq8xK2mP9vL4nR7tW3yB6cF1dH5j",
    "x-api-key: Zq8xK2mP9vL4nR7tW3yB6cF1dH5j",
    'my-secret-token="Zq8xK2mP9vL4nR7tW3yB6cF1dH5j"',
    "DB-PASS = Zq8xK2mP9vL4nR7tW3yB6cF1dH5j",
    "export AUTH-TOKEN=Zq8xK2mP9vL4nR7tW3yB6cF1dH5j",
])
def test_generic_assignment_with_hyphenated_names(text):
    findings = scan(text, config=NO_ENTROPY)
    assert [f.kind for f in findings] == ["generic-assignment"]
    assert findings[0].value == "Zq8xK2mP9vL4nR7tW3yB6cF1dH5j"


@pytest.mark.parametrize("text", [
    "https://x.com/?x.token.y=Zq8xK2mP9vL4nR7tW3yB6cF1dH5j",
    "https://x.com/?a=1&keyname=Zq8xK2mP9vL4nR7tW3yB6cF1dH5j#frag",
    "https://x.com/?my-sig=Zq8xK2mP9vL4nR7tW3yB6cF1dH5j&b=2",
])
def test_url_query_keyword_anywhere_in_the_parameter_name(text):
    findings = scan(text, config=NO_ENTROPY)
    assert [f.kind for f in findings] == ["url-query-secret"]
    assert findings[0].value == "Zq8xK2mP9vL4nR7tW3yB6cF1dH5j"


def test_url_query_value_stops_at_json_delimiters():
    body = ('{"messages":['
            '{"role":"user","content":"see https://x.example.com/f?sig=abcdefgh12"},'
            '{"role":"assistant","content":"ok then"},'
            '{"role":"user","content":"thanks"}]}')
    findings = scan(body, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("url-query-secret", "abcdefgh12")]
    finding = findings[0]
    rewritten = body[:finding.start] + "[REDACTED:url-query-secret]" + body[finding.end:]
    assert json.loads(rewritten)["messages"][1]["content"] == "ok then"
    assert len(json.loads(rewritten)["messages"]) == 3


@pytest.mark.parametrize("suffix", ['"', '"}', '"} ', "'", "]", "}"])
def test_url_query_value_does_not_swallow_a_closing_delimiter(suffix):
    text = f"https://x.example.com/f?key=abcdefgh12{suffix}"
    findings = scan(text, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("url-query-secret", "abcdefgh12")]


def test_url_query_without_a_keyword_or_an_equals_sign_is_not_a_finding():
    text = "https://x.com/?a.b=Zq8xK2mP9vL4nR7tW3yB6cF1dH5j&token&key.Zq8xK2mP9vL4nR7tW3yB6cF1dH5j"
    assert scan(text, config=NO_ENTROPY) == []


@pytest.mark.parametrize("text", [
    "https://huggingface.co/api/models?author=loom-fun&search=mimo",
    "https://x.com/?author=loom_fun&sig=loom-fun-x",
    "https://x.com/?pass=by-author&key=well-known",
])
def test_url_query_keeps_a_value_that_is_words_joined_by_hyphens(text):
    assert scan(text, config=NO_ENTROPY) == []


def test_url_query_still_catches_a_secret_next_to_a_plain_value():
    text = "https://x.com/?author=loom-fun&sig=Zq8xK2mP9vL4nR7tW3yB6cF1dH5j"
    findings = scan(text, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("url-query-secret", "Zq8xK2mP9vL4nR7tW3yB6cF1dH5j")]


def test_url_query_value_with_a_digit_is_still_a_finding():
    text = "https://x.com/?author=loom-fun2"
    assert [f.kind for f in scan(text, config=NO_ENTROPY)] == ["url-query-secret"]


def test_clean_text_has_no_findings():
    text = (
        "Hi! Can you review this Python function that sorts a list? "
        "It uses sorted() with a lambda and lives in utils/helpers.py."
    )
    assert scan(text, config=ScanConfig(rules=load_rules())) == []


def test_clean_code_has_no_findings():
    text = (
        "const secretKey = process.env.SECRET_KEY;\n"
        "export default function handler(req, res) { res.status(200).json({ ok: true }) }"
    )
    assert scan(text, config=ScanConfig(rules=load_rules())) == []


def test_entropy_math():
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == 2.0
    assert shannon_entropy("") == 0.0


def test_entropy_catches_random_secret():
    text = "my bank password is Zq8xK2mP9vL4nR7tW3yB6cF1dH5j and it stays between us"
    findings = scan(text)
    assert any(f.kind == "entropy" for f in findings)


@pytest.mark.parametrize("text", [
    "commit abc1234def5678901234abc1234def5678901234 on branch main",
    "see /usr/local/lib/python3.11/site-packages/mitmproxy/addons",
    "Pneumonoultramicroscopicsilicovolcanoconiosis is a long word",
    "https://docs.python.org/3/library/hashlib.html",
    "id=3f2504e0-4f89-11d3-9a0c-0305e82c3301",
    "file: Muse-Glimmer-30B-KQuant-Dynamic-Q4_K_XL.gguf",
    "file: DeepSeek-V4.1-Flash-1017-IQ2_XXS-Q2_K-imatrix.gguf",
    "weights/Mistral-Small-3.1-24B-Instruct-2506-Q4_K_M.safetensors",
    "shards/train-00000-of-00004-3f2504e04f8911d3.bart.safetensors",
])
def test_entropy_avoids_false_positives(text):
    findings = [f for f in scan(text) if f.kind == "entropy"]
    assert findings == [], f"entropy false positive in: {text}"


@pytest.mark.parametrize("text", [
    "Zq8xK2mP9vL4nR7tW3yB6cF1dH5j.txt",
    "Zq8xK2mP9vL4nR7tW3yB6cF1dH5j",
    "a/b/Zq8xK2mP9vL4nR7tW3yB6cF1dH5j",
])
def test_entropy_still_catches_a_random_value_that_holds_no_separator(text):
    assert entropy_kinds(text) == ["entropy"]


@pytest.mark.parametrize("extension", ["txt", "json"])
def test_entropy_still_catches_a_random_token_written_as_a_file_name(extension):
    digest = base64.b64encode(hashlib.sha512(b"keyfence #409").digest()).decode()
    token = "".join(c for c in digest if c.isalnum())[:48]
    assert entropy_kinds(f"saved to {token}.{extension}") == ["entropy"]


def test_entropy_token_position_is_exact():
    secret = "Zq8xK2mP9vL4nR7tW3yB6cF1dH5j"
    text = f"prefix ({secret}), suffix"
    f = next(f for f in scan(text) if f.kind == "entropy")
    assert text[f.start:f.end] == secret


RANDOM = "Zq8xK2mP9vL4nR7tW3yB6cF1dH5jXw2Kp"


def entropy_kinds(text, **kwargs):
    return [f.kind for f in scan(text, config=ScanConfig(**kwargs)) if f.kind == "entropy"]


def test_entropy_skips_api_object_ids():
    text = f"tool_use_id toolu_01{RANDOM} and msg_01{RANDOM} and call_{RANDOM} and chatcmpl-{RANDOM}"
    assert entropy_kinds(text) == []


def test_entropy_skips_base64_encoded_json():
    blob = base64.b64encode(json.dumps({"user": "x", "session": RANDOM}).encode()).decode()
    urlsafe = base64.urlsafe_b64encode(json.dumps([{"event": RANDOM}]).encode()).decode()
    assert blob.startswith("eyJ")
    assert entropy_kinds(f"payload {blob} and {urlsafe}") == []


def test_entropy_still_catches_base64_that_is_not_json():
    blob = base64.b64encode(f"user:{RANDOM}".encode()).decode()
    assert entropy_kinds(f"Authorization: Basic {blob}") == ["entropy"]


def test_entropy_skips_overlong_tokens():
    long_token = (RANDOM * 20)[:600]
    assert entropy_kinds(f"blob {long_token}") == []
    assert entropy_kinds(f"blob {long_token}", entropy_max_length=1000) == ["entropy"]


def test_entropy_skips_data_uris():
    assert entropy_kinds(f"src=data:image/png;base64,{RANDOM}{RANDOM}") == []


def test_entropy_respects_json_key_context():
    body = json.dumps({"signature": RANDOM, "id": f"x{RANDOM}", "text": f"the value is {RANDOM}"})
    findings = [f for f in scan(body) if f.kind == "entropy"]
    assert len(findings) == 1
    assert body[findings[0].start:findings[0].end] == RANDOM
    assert findings[0].start > body.index('"text"')


def test_entropy_key_context_covers_token_at_start_of_value():
    body = json.dumps({"delta": {"signature": RANDOM + RANDOM}, "other": "x"})
    assert entropy_kinds(body) == []


def test_entropy_skips_lockfile_hashes_and_code_expressions():
    sri = "sha512-" + base64.b64encode(bytes(range(64))).decode()
    gosum = "h1:" + base64.b64encode(bytes(range(32))).decode()
    assert entropy_kinds(f"integrity {sri} and {gosum}") == []
    assert entropy_kinds(f"secret_group={RANDOM}.groupindex") == []
    assert entropy_kinds(f"value {RANDOM}==") == ["entropy"]


def test_entropy_ignores_non_ascii_runs():
    text = "Open…。Use日本語のテキストは空白がないので長い一つのトークンになる。Use"
    assert entropy_kinds(text) == []
    assert entropy_kinds(f"ascii {RANDOM} here") == ["entropy"]


def test_generic_assignment_ignores_already_redacted_values():
    text = "GITHUB_TOKEN=[REDACTED]\nDB_PASSWORD=[REDACTED:vault]\napi_key: <<SECRET_0123456789>>"
    assert scan(text, config=NO_ENTROPY) == []


def _random_value(seed, length, alphabet="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"):
    import random
    r = random.Random(seed)
    return "".join(r.choice(alphabet) for _ in range(length))


ENV_KEY = _random_value(1, 40, "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789/+")
ENV_HEX = _random_value(2, 128, "0123456789abcdef")
ENV_SHORT = _random_value(3, 16)


@pytest.mark.parametrize("name", ["AWS_SECRET_ACCESS_KEY", "SECRET_KEY", "JWT_SECRET_KEY", "SECRET_KEY_BASE", "MYSQL_PWD", "SMTP_PASS"])
def test_generic_assignment_catches_common_env_names(name):
    value = ENV_HEX if name == "SECRET_KEY_BASE" else ENV_SHORT if name.endswith(("PWD", "PASS")) else ENV_KEY
    findings = scan(f"{name}={value}\n", config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("generic-assignment", value)]


def test_generic_assignment_catches_a_value_that_starts_with_a_slash():
    value = "/" + ENV_KEY[1:]
    findings = scan(f"DB_PASSWORD={value}\n", config=NO_ENTROPY)
    assert [f.value for f in findings] == [value]


@pytest.mark.parametrize("template", [
    "SECRET_KEY = '{}'",
    '{{"password":"{}"}}',
    "{{'PASSWORD': '{}'}}",
    '"db_password": "{}",',
])
def test_generic_assignment_catches_quoted_keys(template):
    findings = scan(template.format(ENV_SHORT), config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("generic-assignment", ENV_SHORT)]


@pytest.mark.parametrize("line", [
    "app.config['SECRET_KEY'] = '{}'",
    'os.environ["DB_PASSWORD"] = "{}"',
    'ENV["API_TOKEN"] = "{}"',
    'settings["password"] = "{}"',
])
def test_generic_assignment_catches_a_secret_set_through_a_subscript(line):
    findings = scan(line.format(ENV_SHORT), config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("generic-assignment", ENV_SHORT)]


@pytest.mark.parametrize("line", [
    "[api-key]: https://docs.example.com/guides/api-key",
    "[password]: https://example.com/account/reset",
    "[^token]: Tokenization happens first.",
    "const headers = { [apiKey]: 'placeholder-value' }",
    '{row["token"]: "constant-label" for row in rows}',
    "sessions[token] = 'authenticated'",
    "cache[token] = user_record",
    "env[DB_PASSWORD] = 'authenticated'",
    'os.environ["PWD"] = "/home/u/proj@2"',
    'config["password"] = get_password()',
    'headers["token"] = token_value',
])
def test_generic_assignment_keeps_a_bracketed_name_that_holds_no_literal_secret(line):
    assert scan(line, config=NO_ENTROPY) == []


def test_generic_assignment_catches_a_secret_set_through_a_subscript_in_a_json_body():
    body = json.dumps({"content": "os.environ['DB_PASSWORD'] = '" + ENV_SHORT + "'\n"})
    findings = scan(body, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("generic-assignment", ENV_SHORT)]
    assert body[findings[0].start:findings[0].end] == ENV_SHORT


def test_generic_assignment_keeps_an_ampersand_in_the_value_but_not_a_url_query():
    findings = scan(f"DB_PASSWORD=p&{ENV_SHORT}\n", config=NO_ENTROPY)
    assert [f.value for f in findings] == [f"p&{ENV_SHORT}"]
    for tail in ("&next=/home", "&amp;next=/home", "&&npm start"):
        findings = scan(f"see https://example.com/login?password={ENV_SHORT}{tail}", config=NO_ENTROPY)
        assert [f.value for f in findings] == [ENV_SHORT]


def test_generic_assignment_keeps_a_value_with_parentheses_that_is_not_a_call():
    value = "k9#x(" + ENV_SHORT + ")z!q-_=+"
    findings = scan(f"SECRET_KEY = '{value}'", config=NO_ENTROPY)
    assert [f.value for f in findings] == [value]


@pytest.mark.parametrize("text", [
    "const secretKey = process." + "env.SECRET_KEY;",
    "const SECRET_KEY = process." + "env.SECRET_KEY;",
    'SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]',
    '"add-secret": cmd_add_secret,',
    "secret_name: my-app-database",
    "secretKeyRef: database-credentials",
    "secretKey = loadKeyFromVault",
    "token_url: https://oauth2.googleapis.com/token",
    "proxy_bypass=localhost,127.0.0.1",
    "GIT_ASKPASS=/usr/lib/git-core/git-gui--askpass",
    "PWD=/home/user/projects/app",
    '"secret_key": "${SECRET_KEY}"',
    "MYSQL_PWD=$MYSQL_ROOT_PASSWORD",
    "--- PASS: TestParseConfig (0.00s)",
    "    --- PASS: TestServer/handles_empty_body (0.01s)",
    "PASS: t0001-init.sh",
    "secret_key = var.secret_key",
    "secret_access_key = aws_iam_access_key.deploy.secret",
    'let token = std::env::var("GITHUB_TOKEN")?;',
    "let token = Token::new(&config);",
    'const token = req.headers.authorization?.split(" ")[1];',
    "token = self->get_token(ctx);",
])
def test_generic_assignment_ignores_names_and_values_that_are_not_secrets(text):
    assert scan(text, config=NO_ENTROPY) == []


def test_entropy_checks_the_value_of_a_name_value_token():
    assert entropy_kinds(f"WEBHOOK_SIGNING={RANDOM}") == ["entropy"]
    found = [f for f in scan(f"export WEBHOOK_SIGNING={RANDOM}") if f.kind == "entropy"]
    assert [f.value for f in found] == [RANDOM]
    assert entropy_kinds(f"--signing={RANDOM}") == []
    assert entropy_kinds(f"WEBHOOK={RANDOM}=x{RANDOM}") == []


def test_generic_assignment_ignores_code_expressions():
    assert scan("token = self._placeholder(f.value, mapping)", config=NO_ENTROPY) == []
    assert scan("token = raw.strip('.,:=!?')", config=NO_ENTROPY) == []


def test_entropy_key_context_only_applies_to_json_bodies():
    assert entropy_kinds(f"signature: {RANDOM}") == ["entropy"]


def test_string_value_spans_tracks_keys_through_nesting():
    body = '{"a": "v1", "list": [{"id": "v2", "text": "v3"}, "v4"], "esc": "q\\"uote", "n": 1}'
    found = {body[s:e]: key for s, e, key in string_value_spans(body)}
    assert found == {"v1": "a", "v2": "id", "v3": "text", "v4": "list", 'q\\"uote': "esc"}


def test_string_value_spans_on_unbalanced_input_does_not_crash():
    assert string_value_spans('}}]"loose"') == [(4, 9, None)]


def test_realistic_claude_code_body_is_clean():
    signature = base64.b64encode(bytes(range(256)) * 2).decode()
    image = base64.b64encode(b"\x89PNG" + bytes(range(200))).decode()
    body = json.dumps({
        "model": "claude-fable-5-1",
        "system": "You are Claude Code.",
        "messages": [
            {"role": "user", "content": "run the tests"},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "I will run pytest", "signature": signature},
                {"type": "tool_use", "id": f"toolu_01{RANDOM}", "name": "Bash", "input": {"command": "pytest -q"}},
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": f"toolu_01{RANDOM}", "content": "155 passed"},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": image}},
            ]},
        ],
        "metadata": {"user_id": f"user_{RANDOM}{RANDOM}"},
    })
    telemetry = json.dumps({"events": [
        base64.b64encode(json.dumps({"session": RANDOM, "n": i}).encode()).decode() for i in range(5)
    ]})
    cfg = ScanConfig(rules=load_rules())
    assert scan(body, config=cfg) == []
    assert scan(telemetry, config=cfg) == []


ENV_BODY = json.dumps({"content": "GITHUB_TOKEN=ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\nDB_PASSWORD=senha-do-banco-de-teste-2026\n"})


def test_values_stop_at_json_escapes():
    findings = scan(ENV_BODY, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [
        ("github-token", "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
        ("generic-assignment", "senha-do-banco-de-teste-2026"),
    ]


def test_vault_candidates_stop_at_json_escapes(tmp_path):
    vault = Vault(path=tmp_path / "vault.json")
    vault.add("senha-do-banco-de-teste-2026")
    findings = scan(ENV_BODY, vault=vault, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [
        ("github-token", "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
        ("vault", "senha-do-banco-de-teste-2026"),
    ]


def test_url_query_value_stops_at_json_escapes():
    body = json.dumps({"t": "see https://x.com/a?token=AbCdEfGhIjKlMnOpQrStUvWxYz012345\nnext"})
    findings = scan(body, config=NO_ENTROPY)
    assert [f.value for f in findings] == ["AbCdEfGhIjKlMnOpQrStUvWxYz012345"]


def test_findings_carry_json_key():
    findings = scan(ENV_BODY, config=NO_ENTROPY)
    assert {f.key for f in findings} == {"content"}
    nested = json.dumps({"messages": [{"role": "user", "content": [{"type": "text", "text": f"pw {RANDOM}"}]}]})
    assert [f.key for f in scan(nested)] == ["text"]
    assert scan("token: ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", config=NO_ENTROPY)[0].key is None


def test_entropy_disabled_by_config():
    text = "value Zq8xK2mP9vL4nR7tW3yB6cF1dH5j here"
    assert scan(text, config=NO_ENTROPY) == []


def test_patterns_disabled_by_config():
    cfg = ScanConfig(patterns_enabled=False, entropy_enabled=False)
    assert scan("token: ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", config=cfg) == []


def test_gitleaks_rules_run_with_patterns_disabled():
    token = "dop_v1_" + "a1b2c3d4" * 8
    cfg = ScanConfig(
        patterns_enabled=False, entropy_enabled=False, gitleaks=True, rules=load_rules(),
    )
    findings = scan(f"token {token}", config=cfg)
    assert [f.kind for f in findings] == ["digitalocean-pat"]


def test_patterns_run_with_gitleaks_disabled():
    cfg = ScanConfig(patterns_enabled=True, entropy_enabled=False, gitleaks=False)
    findings = scan("token: ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", config=cfg)
    assert findings


@pytest.fixture
def vault(tmp_path):
    return Vault(path=tmp_path / "vault.json")


def test_vault_detects_registered_secret(vault):
    vault.add("senha-do-postgres-producao-2026")
    text = "connect with psql -U app -W senha-do-postgres-producao-2026 -h db.internal"
    findings = scan(text, vault=vault)
    assert any(f.kind == "vault" for f in findings)


def test_vault_detects_secret_after_equals(vault):
    vault.add("tokenSemFormatoNenhum12345")
    findings = scan("DB_TOKEN=tokenSemFormatoNenhum12345", vault=vault)
    assert any(f.kind == "vault" for f in findings)


def test_vault_detects_secret_with_trailing_punctuation(vault):
    vault.add("tokenSemFormatoNenhum12345")
    findings = scan("the value is tokenSemFormatoNenhum12345.", vault=vault)
    assert [f.kind for f in findings] == ["vault"]
    assert findings[0].value == "tokenSemFormatoNenhum12345"


def test_vault_reports_every_occurrence(vault):
    vault.add("tokenSemFormatoNenhum12345")
    text = "a tokenSemFormatoNenhum12345 b tokenSemFormatoNenhum12345"
    assert len([f for f in scan(text, vault=vault) if f.kind == "vault"]) == 2


def test_vault_wins_over_pattern_on_overlap(vault):
    key = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    vault.add(key)
    findings = scan(f"token={key}", vault=vault)
    assert [f.kind for f in findings] == ["vault"]


def test_canary_is_reported_as_its_own_kind(vault):
    vault.add_canary("ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", "/work/.env")
    findings = scan("token=ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", vault=vault)
    assert [f.kind for f in findings] == ["canary"]


def test_empty_vault_is_skipped(vault):
    assert scan("token=ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", vault=vault, config=NO_ENTROPY)[0].kind == "github-token"


def test_allowlist_suppresses_finding():
    fake = "sk-proj-Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv"
    cfg = ScanConfig(entropy_enabled=False, allowlist=[fake])
    assert scan(f"doc example: {fake}", config=cfg) == []


def test_no_overlapping_findings():
    text = "OPENAI_API_KEY=sk-proj-Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv"
    findings = scan(text, config=ScanConfig(rules=load_rules()))
    spans = sorted((f.start, f.end) for f in findings)
    for (s1, e1), (s2, e2) in zip(spans, spans[1:]):
        assert e1 <= s2, "overlapping findings"


def test_masked_preview_hides_secret():
    findings = scan("token: ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
    f = findings[0]
    assert f.value not in f.masked
    assert Finding("x", "short", 0, 5).masked == "*****"


@pytest.mark.parametrize("length, preview", [
    (12, "*" * 12),
    (23, "*" * 23),
    (24, "ab…wx (24 chars)"),
])
def test_masked_preview_shows_characters_only_from_24_on(length, preview):
    value = "abcdefghijklmnopqrstuvwxyz0123456789"[:length]
    assert Finding("x", value, 0, length).masked == preview


def test_gitleaks_rules_extend_builtins():
    cfg = ScanConfig(entropy_enabled=False, rules=load_rules())
    text = f"the adobe value is {ADOBE_SECRET} here"
    assert [f.kind for f in scan(text, config=cfg)] == ["adobe-client-secret"]
    assert scan(text, config=NO_ENTROPY) == []


def test_gitleaks_rules_are_skipped_without_keywords():
    cfg = ScanConfig(entropy_enabled=False, rules=load_rules())
    assert scan("nothing to see here, plain text only", config=cfg) == []


def test_builtin_rules_take_priority_over_gitleaks():
    cfg = ScanConfig(entropy_enabled=False, rules=load_rules())
    findings = scan("OPENAI_API_KEY=sk-proj-Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv", config=cfg)
    assert [f.kind for f in findings] == ["openai-api-key"]


def test_gitleaks_entropy_threshold_filters_low_entropy_matches():
    rule = next(r for r in load_rules(disabled=()) if r.name == "generic-api-key")
    assert rule.min_entropy > 0
    assert _scan_rules("api_key = 'aaaaaaaaaaaaaaaaaaaaaaaa'", [rule]) == []
    found = _scan_rules("api_key = 'Zq8xK2mP9vL4nR7tW3yB6cF1dH5j'", [rule])
    assert (found[0].kind, found[0].value) == ("generic-api-key", "Zq8xK2mP9vL4nR7tW3yB6cF1dH5j")


def test_builtin_rule_names_are_unique():
    names = [r.name for r in BUILTIN_RULES]
    assert len(names) == len(set(names))


HOST = "db.internal.example.com"


def ignoring(keys=(), values=(), salt=b"salt" * 8):
    return IgnoreList(salt, keys, values)


def test_scan_without_ignore_list_reports_everything(vault):
    vault.add(HOST)
    assert [f.kind for f in scan(f"host {HOST}", vault=vault)] == ["vault"]
    assert scan_report(f"host {HOST}", vault=vault) == ScanReport(scan(f"host {HOST}", vault=vault), 0)


def test_ignored_value_suppresses_vault_and_canary_findings(vault):
    vault.add(HOST)
    vault.add_canary("canary-value-0123456789", "/work/.env")
    text = f"connect to {HOST} with canary-value-0123456789"
    assert [f.kind for f in scan(text, vault=vault, config=NO_ENTROPY)] == ["vault", "canary"]
    report = scan_report(text, vault=vault, config=NO_ENTROPY, ignore=IgnoreList(vault.salt, values=[HOST]))
    assert [f.kind for f in report.findings] == ["canary"] and report.suppressed == 1
    both = IgnoreList(vault.salt, values=[HOST, "canary-value-0123456789"])
    assert scan_report(text, vault=vault, config=NO_ENTROPY, ignore=both) == ScanReport([], 2)


def test_ignored_value_suppresses_pattern_and_query_findings():
    key = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    text = f"token: {key} and GET https://api.example.com/v1?key={RANDOM}&x=1"
    assert [f.kind for f in scan(text, config=NO_ENTROPY)] == ["github-token", "url-query-secret"]
    report = scan_report(text, config=NO_ENTROPY, ignore=ignoring(values=[key]))
    assert [f.kind for f in report.findings] == ["url-query-secret"] and report.suppressed == 1
    report = scan_report(text, config=NO_ENTROPY, ignore=ignoring(values=[RANDOM]))
    assert [f.kind for f in report.findings] == ["github-token"] and report.suppressed == 1
    cfg = ScanConfig(entropy_enabled=False, rules=load_rules())
    text = f"the adobe value is {ADOBE_SECRET} here"
    assert [f.kind for f in scan(text, config=cfg)] == ["adobe-client-secret"]
    assert scan_report(text, config=cfg, ignore=ignoring(values=[ADOBE_SECRET])) == ScanReport([], 1)


def test_ignored_value_suppresses_entropy_findings():
    text = f"value {RANDOM} here"
    assert entropy_kinds(text) == ["entropy"]
    report = scan_report(text, ignore=ignoring(values=[RANDOM]))
    assert report.findings == [] and report.suppressed == 1
    assert scan(text, ignore=ignoring(values=[RANDOM + "x"]))[0].kind == "entropy"


def test_ignored_json_key_suppresses_findings_under_it():
    body = json.dumps({"db_host": RANDOM, "text": f"pw {RANDOM}", "nested": {"DB_HOST": RANDOM}})
    assert [f.key for f in scan(body)] == ["db_host", "text", "DB_HOST"]
    report = scan_report(body, ignore=ignoring(keys=["DB_HOST"]))
    assert [f.key for f in report.findings] == ["text"] and report.suppressed == 2
    assert scan_report(f"db_host: {RANDOM}", ignore=ignoring(keys=["db_host"])).suppressed == 0


def test_suppressed_counts_each_span_once(vault):
    vault.add(RANDOM)
    report = scan_report(f"x {RANDOM}", vault=vault, ignore=IgnoreList(vault.salt, values=[RANDOM]))
    assert report.findings == [] and report.suppressed == 1


def test_ignored_value_does_not_shadow_an_overlapping_secret(vault):
    line = "MIIEpAIBAAKCAQEA7fakefakefakemorefake"
    vault.add(line)
    pem = f"-----BEGIN RSA PRIVATE KEY-----\n{line}\n-----END RSA PRIVATE KEY-----"
    assert [f.kind for f in scan(pem, vault=vault, config=NO_ENTROPY)] == ["vault"]
    report = scan_report(pem, vault=vault, config=NO_ENTROPY, ignore=IgnoreList(vault.salt, values=[line]))
    assert [f.kind for f in report.findings] == ["pem-private-key"] and report.suppressed == 1


ESCAPED_SECRET = "senha-do-postgres-producao-2026"


@pytest.mark.parametrize("escape", ["\\t", "\\n", "\\r", "\\b", "\\f", "\\u0009", "\\\"", "\\\\"])
def test_vault_secret_next_to_a_json_escape_is_found_whole(vault, escape):
    vault.add(ESCAPED_SECRET)
    text = '{"content": "x' + escape + ESCAPED_SECRET + escape + 'y"}'
    findings = scan(text, vault=vault, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("vault", ESCAPED_SECRET)]
    assert findings[0].start == text.index(ESCAPED_SECRET)


def test_entropy_span_after_a_json_escape_starts_at_the_value():
    secret = "xK9vQ2mZ8pL4nR7tW3yB6cH1dF5gJ0sA"
    text = json.dumps({"content": "prefix\t" + secret + " suffix\n"})
    findings = [f for f in scan(text) if f.kind == "entropy"]
    assert [text[f.start:f.end] for f in findings] == [secret]


def test_a_path_after_a_tab_is_not_an_entropy_finding():
    path = "/private/tmp/claude-501/-Users-victor-Repositories-GNX/465047be-5046-4991-9abd-63a734f1818f/scratchpad/gnx-3408/SPEC.md"
    text = json.dumps({"content": "prefix\t" + path + " suffix\n"})
    assert scan(text) == []


def test_plain_text_keeps_the_letter_after_a_backslash(vault):
    vault.add("token-abc-def-ghi-jkl-mno-2026")
    text = "C:\\repo\\token-abc-def-ghi-jkl-mno-2026 next"
    assert [f.value for f in scan(text, vault=vault, config=NO_ENTROPY)] == ["token-abc-def-ghi-jkl-mno-2026"]


GHP = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"


@pytest.mark.parametrize("escape", ["\\t", "\\n", "\\r", "\\b", "\\f", "\\u0009"])
def test_builtin_rule_after_a_json_escape_keeps_its_own_label(escape):
    text = '{"content": "x' + escape + GHP + '"}'
    [finding] = scan(text, config=NO_ENTROPY)
    assert finding.kind == "github-token" and finding.value == GHP
    assert text[finding.start:finding.end] == GHP


def test_a_rule_spanning_an_escape_reports_the_decoded_value():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7fakefakefake\n-----END RSA PRIVATE KEY-----"
    sent = json.dumps(pem)[1:-1]
    text = json.dumps({"content": pem})
    [finding] = scan(text, config=NO_ENTROPY)
    assert finding.kind == "pem-private-key" and finding.value == pem
    assert text[finding.start:finding.end] == sent


def test_escaped_backslash_before_a_letter_is_not_a_boundary():
    text = json.dumps({"content": "C:\\t" + GHP})
    assert scan(text, config=NO_ENTROPY) == []
    findings = scan(text, config=ScanConfig(entropy_enabled=False, rules=load_rules()))
    assert [(f.kind, f.value) for f in findings] == [("github-pat", GHP)]


def test_plain_text_is_not_decoded():
    text = "x\\t" + GHP
    assert scan(text, config=NO_ENTROPY) == []
    findings = scan(text, config=ScanConfig(entropy_enabled=False, rules=load_rules()))
    assert [(f.kind, f.value) for f in findings] == [("github-pat", GHP)]


GITHUB_TOKEN = fake("ghp_", "0123456789abcdefghijABCDEFGHIJ012345")


def escaped_body(content: str, ensure_ascii: bool = True) -> str:
    return json.dumps({"messages": [{"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "toolu_01", "content": content}]}]},
        ensure_ascii=ensure_ascii)


@pytest.mark.parametrize("ensure_ascii", [True, False])
def test_double_quoted_assignment_inside_a_json_body(ensure_ascii):
    body = escaped_body('password: "Hunter2Hunter2x"\n', ensure_ascii)
    findings = scan(body, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("generic-assignment", "Hunter2Hunter2x")]
    assert body[findings[0].start:findings[0].end] == "Hunter2Hunter2x"


@pytest.mark.parametrize("ensure_ascii", [True, False])
def test_vault_secret_with_punctuation_or_spaces_inside_quotes(vault, ensure_ascii):
    vault.add("Pa55,word!xyz")
    vault.add("correct horse battery staple")
    body = escaped_body(
        'password: "Pa55,word!xyz"\n'
        "psql -W 'Pa55,word!xyz'\n"
        'phrase: "correct horse battery staple"\n', ensure_ascii)
    findings = scan(body, vault=vault, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [
        ("vault", "Pa55,word!xyz"),
        ("vault", "Pa55,word!xyz"),
        ("vault", "correct horse battery staple"),
    ]


@pytest.mark.parametrize("ensure_ascii", [True, False])
def test_non_ascii_vault_secret_inside_a_json_body(vault, ensure_ascii):
    vault.add("senhaçãoSegura1")
    body = escaped_body("a senha guardada é senhaçãoSegura1 aqui", ensure_ascii)
    findings = scan(body, vault=vault, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("vault", "senhaçãoSegura1")]
    assert json.loads('"' + body[findings[0].start:findings[0].end] + '"') == "senhaçãoSegura1"


def test_builtin_rule_matches_right_after_a_json_escape():
    body = json.dumps({"content": "x\t" + GITHUB_TOKEN})
    findings = scan(body, config=ScanConfig(entropy_enabled=False, rules=load_rules()))
    assert [(f.kind, f.value) for f in findings] == [("github-token", GITHUB_TOKEN)]
    assert body[findings[0].start:findings[0].end] == GITHUB_TOKEN


def test_vault_secret_written_as_a_surrogate_pair_is_found(vault):
    secret = "chave🔑secreta2026"
    vault.add(secret)
    body = escaped_body(f"a chave é {secret} aqui")
    findings = scan(body, vault=vault, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("vault", secret)]
    assert json.loads('"' + body[findings[0].start:findings[0].end] + '"') == secret


def test_a_lone_surrogate_escape_does_not_break_the_scan(vault):
    vault.add("senha-de-teste-para-medir-2026")
    body = '{"content": "broken \\ud83d here senha-de-teste-para-medir-2026"}'
    findings = scan(body, vault=vault, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("vault", "senha-de-teste-para-medir-2026")]
    assert body[findings[0].start:findings[0].end] == "senha-de-teste-para-medir-2026"


@pytest.mark.parametrize("text", [
    json.dumps({"content": "heroku auth:token\n01234567-89ab-cdef-0123-456789abcdef"}),
    "heroku auth:token\n01234567-89ab-cdef-0123-456789abcdef",
])
def test_heroku_key_stays_found_across_a_newline(text):
    findings = scan(text, config=NO_ENTROPY)
    assert [f.kind for f in findings] == ["heroku-uuid-key"]


def test_bare_backslash_u_in_text_body_does_not_raise():
    text = r'[INFO] opened "C:\users\me\app.ini"'
    findings = scan(text, config=NO_ENTROPY)
    assert findings == []


def test_bare_backslash_u_in_json_string_value_is_kept_raw(vault):
    vault.add("secret-value-2026")
    body = '{"content": "path C:\\\\users\\\\me secret-value-2026"}'
    findings = scan(body, vault=vault, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("vault", "secret-value-2026")]


def test_ghp_token_after_bare_backslash_in_text_body_is_found():
    GHP = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    text = r"something\\" + GHP
    findings = scan(text, config=ScanConfig(entropy_enabled=False, patterns_enabled=True))
    assert [(f.kind, f.value) for f in findings] == [("github-token", GHP)]


def test_unpaired_surrogate_decoded_to_replacement_char(vault):
    vault.add("vault-secret-value-2026")
    body = '{"content": "cut \\ud83dvault-secret-value-2026 end"}'
    findings = scan(body, vault=vault, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("vault", "vault-secret-value-2026")]


def test_ghp_token_after_unpaired_surrogate_is_found():
    GHP = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    body = '{"content": "cut \\ud83d' + GHP + ' end"}'
    findings = scan(body, config=ScanConfig(entropy_enabled=False, patterns_enabled=True))
    assert [(f.kind, f.value) for f in findings] == [("github-token", GHP)]


def test_surrogateescape_byte_next_to_registered_secret_is_found_without_exception(vault):
    secret = "hunter2-registered-secret"
    vault.add(secret)
    raw_bytes = b'{"messages":[{"role":"user","content":"x ' + secret.encode() + b'\xff"}]}'
    body = raw_bytes.decode("utf-8", errors="surrogateescape")
    findings = scan(body, vault=vault, config=NO_ENTROPY)
    assert [(f.kind, f.value) for f in findings] == [("vault", secret)]


VAULT_DELIMITER_SECRET = "hunter" + "2" + "pass"


@pytest.mark.parametrize("template", [
    "https://h.example/{S}/x",
    "path/{S}",
    "#{S}",
    "a@{S}",
    "{S}+b",
    "{S}%20",
    "*{S}*",
    "~{S}",
    "a:{S}:b",
    "-p{S}",
    "${S}",
    "https://h.example/hook/{S}",
    "/api?x=1&token={S}",
    "pw={S}|grep x",
    "echo {S}|base64",
    "x|{S}",
    "{S}|x",
    "[{S}]",
    "({S})",
    "mysql -u root --password={S} db",
    "curl -u admin:{S} https://h",
])
def test_vault_catches_secret_across_url_paths_colons_flags_and_symbols(vault, template):
    vault.add(VAULT_DELIMITER_SECRET)
    cfg = ScanConfig(patterns_enabled=False, entropy_enabled=False, gitleaks=False)
    case = template.format(S=VAULT_DELIMITER_SECRET)
    body = json.dumps({"messages": [{"role": "user", "content": case}]})
    findings = scan(body, vault=vault, config=cfg)
    assert [(f.kind, f.value) for f in findings] == [("vault", VAULT_DELIMITER_SECRET)]
    f = findings[0]
    assert body[f.start:f.end] == VAULT_DELIMITER_SECRET
    rewritten = body[:f.start] + "[REDACTED:vault]" + body[f.end:]
    assert json.loads(rewritten)["messages"][0]["content"] == template.format(S="[REDACTED:vault]")


VAULT_PIPE_SECRET = "Qx7" + "|" + "kP2q9abcQ" + "LmN2"


@pytest.mark.parametrize("template", ["x/{S}", "https://h.example/{S}", "u:{S}@host", "a#{S}", "-p{S}", "{S}"])
def test_vault_catches_a_secret_that_holds_a_pipe_next_to_another_separator(vault, template):
    vault.add(VAULT_PIPE_SECRET)
    cfg = ScanConfig(patterns_enabled=False, entropy_enabled=False, gitleaks=False)
    body = json.dumps({"messages": [{"role": "user", "content": template.format(S=VAULT_PIPE_SECRET)}]})
    findings = scan(body, vault=vault, config=cfg)
    assert [(f.kind, f.value) for f in findings] == [("vault", VAULT_PIPE_SECRET)]


def test_vault_delimiter_split_skips_pieces_shorter_than_min_length(vault, monkeypatch):
    vault.add(VAULT_DELIMITER_SECRET)
    checked = []
    orig_contains = vault.contains

    def tracking_contains(val):
        checked.append(val)
        return orig_contains(val)

    monkeypatch.setattr(vault, "contains", tracking_contains)
    cfg = ScanConfig(patterns_enabled=False, entropy_enabled=False, gitleaks=False)
    scan("https://h.example/a/bb/ccc/" + VAULT_DELIMITER_SECRET, vault=vault, config=cfg)
    assert all(len(c) >= vault.min_length for c in checked)


VAULT_PUNCTUATED_SECRET = "Pa" + ";ss,w0rd(x)9"


@pytest.mark.parametrize("template", ["DB_PASSWORD={S} next", "password: {S} next", "x={S}"])
def test_vault_catches_a_secret_with_token_split_characters_after_an_assignment(vault, template):
    vault.add(VAULT_PUNCTUATED_SECRET)
    cfg = ScanConfig(patterns_enabled=False, entropy_enabled=False, gitleaks=False)
    body = json.dumps({"messages": [{"role": "user", "content": template.format(S=VAULT_PUNCTUATED_SECRET)}]})
    findings = scan(body, vault=vault, config=cfg)
    assert [(f.kind, f.value) for f in findings] == [("vault", VAULT_PUNCTUATED_SECRET)]


VAULT_ONLY = ScanConfig(patterns_enabled=False, entropy_enabled=False, gitleaks=False)
SEPARATED_SECRETS = {
    "punctuation": "Pa" + ";ss,w0rd(x)9",
    "double quote": "aB3" + '"xK9qLmN2',
    "single quote": "aB3" + "'xK9qLmN2",
    "backslash": "aB3" + "\\xK9qLmN2",
    "space": "correct" + " horse battery",
    "tab": "correct" + "\thorse\tbattery",
    "newline": "line one" + "\nline two",
    "starts with one": ";lead" + "ing secret",
    "ends with one": "trail" + "ing secret;",
    "quoted": '"aB3 xK9' + 'qLmN2"',
    "bracketed": "(aB3)" + " xK9qLmN2 ]}",
    "accents": "senha" + " \u00e7\u00e3 segura 1",
    "emoji": "chave" + " \U0001f511 secreta 2026",
    "wide space": "chave" + "\u3000secreta",
    "only separators": "(;)," * 3,
}
RUNNING_TEXT = [
    "my password is {S} ok",
    "mysql -u root -p{S} db",
    "user,{S},host",
    "{S}",
    "the value '{S}' is set",
    'the value "{S}" is set',
]
EDGE_TEXT = [
    "the password is {S}.",
    "is it {S}?",
    "it is ...{S}...",
    "echo {S}|base64",
    "see x/{S}/y",
    "[{S}]",
    "({S}).",
    "\u3000{S}\u3000",
    "\u4e2d\u6587 {S} \u4e2d\u6587",
    "A=1\nDB_PASSWORD={S}\nB=2",
    "password: {S} next",
    "mysql -u root --password={S} db",
    "curl -u admin:{S} https://h",
    "https://u:{S}@h.example/x",
]


def cut(body: str, findings) -> str:
    for f in sorted(findings, key=lambda found: found.start, reverse=True):
        body = body[:f.start] + "[REDACTED:vault]" + body[f.end:]
    return body


@pytest.mark.parametrize("config", [VAULT_ONLY, ScanConfig()], ids=["vault only", "default"])
@pytest.mark.parametrize("secret", SEPARATED_SECRETS.values(), ids=SEPARATED_SECRETS)
def test_vault_finds_a_secret_that_holds_separators_in_plain_text(vault, secret, config):
    vault.add(secret)
    for template in RUNNING_TEXT + EDGE_TEXT:
        text = template.format(S=secret)
        findings = [f for f in scan(text, vault=Vault(path=vault.path), config=config) if f.kind == "vault"]
        assert [(f.value, text[f.start:f.end]) for f in findings] == [(secret, secret)], template


@pytest.mark.parametrize("config", [VAULT_ONLY, ScanConfig()], ids=["vault only", "default"])
@pytest.mark.parametrize("ensure_ascii", [True, False])
@pytest.mark.parametrize("secret", SEPARATED_SECRETS.values(), ids=SEPARATED_SECRETS)
def test_a_secret_that_holds_separators_is_cut_whole_out_of_a_json_body(vault, secret, ensure_ascii, config):
    vault.add(secret)
    for template in RUNNING_TEXT + EDGE_TEXT:
        body = json.dumps({"messages": [{"role": "user", "content": template.format(S=secret)}]},
                          ensure_ascii=ensure_ascii)
        findings = [f for f in scan(body, vault=Vault(path=vault.path), config=config) if f.kind == "vault"]
        assert [f.value for f in findings] == [secret], template
        assert body[findings[0].start:findings[0].end] == json.dumps(secret, ensure_ascii=ensure_ascii)[1:-1]
        rewritten = cut(body, findings)
        assert json.loads(rewritten)["messages"][0]["content"] == template.format(S="[REDACTED:vault]")
        assert all(part not in rewritten for part in re.findall(r"[A-Za-z0-9]{3,}", secret))


@pytest.mark.parametrize("name", ["punctuation", "space"])
def test_a_secret_that_holds_separators_is_not_cut_out_of_a_longer_word(vault, name):
    secret = SEPARATED_SECRETS[name]
    vault.add_many([secret, VAULT_DELIMITER_SECRET])
    assert [f.value for f in scan(f"my password is {secret} ok", vault=vault, config=VAULT_ONLY)] == [secret]
    for template in ["x{S}", "{S}x", "a.{S}", "{S}.b", "-P{S}", "--{S}", "\u4e2d{S}", "{S}\u6587", "-p.{S}"]:
        assert scan(template.format(S=secret), vault=vault, config=VAULT_ONLY) == [], template
        assert scan(template.format(S=VAULT_DELIMITER_SECRET), vault=vault, config=VAULT_ONLY) == [], template


@pytest.mark.parametrize("template", [
    "https://h.example/{S}/x", "path/{S}", "#{S}", "a@{S}", "{S}+b", "{S}%20", "*{S}*", "~{S}", "a:{S}:b", "-p{S}",
    "${S}", "/api?x=1&token={S}", "[{S}]", "({S})", "..{S}!!", ".-p{S}", "x=-p{S}", "{S}.:x", "a/..{S}",
])
def test_a_secret_that_holds_a_space_is_found_wherever_a_plain_secret_is(vault, template):
    spaced = SEPARATED_SECRETS["space"]
    vault.add_many([spaced, VAULT_DELIMITER_SECRET])
    for secret in (VAULT_DELIMITER_SECRET, spaced):
        text = template.format(S=secret)
        assert [text[f.start:f.end] for f in scan(text, vault=vault, config=VAULT_ONLY)] == [secret]


@pytest.mark.parametrize("text", [
    "battery horse correct", "correct-horse-battery", "correct  horse  battery", "correct\nhorse\nbattery",
    "Correct Horse Battery", "correct horse", "horse battery", "correct,horse,battery", "correct horse\tbattery",
    "correct\u00a0horse\u00a0battery", "correct horse batteries", "incorrect horse battery",
])
def test_the_words_of_a_passphrase_in_another_order_or_with_other_separators_do_not_match(vault, text):
    secret = SEPARATED_SECRETS["space"]
    vault.add(secret)
    assert [f.value for f in scan(f"my password is {secret} ok", vault=vault, config=VAULT_ONLY)] == [secret]
    for template in RUNNING_TEXT:
        body = json.dumps({"content": template.format(S=text)})
        assert scan(body, vault=vault, config=VAULT_ONLY) == []
        assert scan(template.format(S=text), vault=vault, config=VAULT_ONLY) == []


def test_a_canary_with_a_space_is_reported_as_a_canary(vault):
    canary = "canary" + " value 0123456789"
    vault.add_canary(canary, "/work/.env")
    text = f"the tool printed {canary} again"
    findings = scan(text, vault=vault, config=VAULT_ONLY)
    assert [(f.kind, f.value, text[f.start:f.end]) for f in findings] == [("canary", canary, canary)]


def test_every_occurrence_of_a_secret_that_holds_a_space_is_reported(vault):
    secret = SEPARATED_SECRETS["space"]
    vault.add(secret)
    text = f"first {secret}, then again{secret}glued"
    assert [text[f.start:f.end] for f in scan(text, vault=vault, config=VAULT_ONLY)] == [secret, secret]


def test_the_longer_of_two_registered_values_that_start_together_is_the_one_reported(vault):
    shorter = "correct-horse" + "-2026"
    longer = shorter + " battery staple"
    vault.add_many([shorter, longer, shorter + " bat", shorter + " b"])
    text = f"my password is {longer} ok, the other is {shorter}"
    assert [text[f.start:f.end] for f in scan(text, vault=vault, config=VAULT_ONLY)] == [longer, shorter]


def test_a_lone_surrogate_near_a_secret_that_holds_a_space_does_not_stop_the_scan(vault):
    secret = SEPARATED_SECRETS["space"]
    vault.add(secret)
    text = "abcdefg " + chr(0xD83D) + " ijklmnop " + chr(0xDCFF) + secret + chr(0xD83D)
    assert [text[f.start:f.end] for f in scan(text, vault=vault, config=VAULT_ONLY)] == [secret]


def test_a_vault_file_from_main_finds_the_secret_once_it_is_registered_again(vault):
    secret = SEPARATED_SECRETS["space"]
    vault.add(secret)
    data = json.loads(vault.path.read_text())
    del data["shapes"]
    vault.path.write_text(json.dumps(data))
    sentence = f"my password is {secret} ok"
    older = Vault(path=vault.path)
    assert scan(sentence, vault=older, config=VAULT_ONLY) == []
    assert [f.value for f in scan(f"the value '{secret}' is set", vault=older, config=VAULT_ONLY)] == [secret]
    older.add(secret)
    assert [f.value for f in scan(sentence, vault=Vault(path=vault.path), config=VAULT_ONLY)] == [secret]


def test_a_secret_shorter_than_a_raised_minimum_length_is_not_looked_for(vault):
    secret = "ab cd" + " ef gh"
    vault.add(secret)
    data = json.loads(vault.path.read_text())
    data["min_length"] = len(secret) + 1
    vault.path.write_text(json.dumps(data))
    raised = Vault(path=vault.path)
    assert raised.shapes == [(2, 11, 2)]
    assert scan(f"my password is {secret} ok", vault=raised, config=VAULT_ONLY) == []


def digests_asked(vault, monkeypatch) -> list[str]:
    asked = []
    contains = vault.contains

    def counting(value):
        asked.append(value)
        return contains(value)

    monkeypatch.setattr(vault, "contains", counting)
    return asked


def test_only_a_stretch_with_the_shape_of_a_registered_value_costs_a_digest(vault, monkeypatch):
    secret = SEPARATED_SECRETS["space"]
    vault.add_many([secret] + ["%s horse%s battery" % ("c" * size, "y" * size) for size in range(8, 208)])
    assert len(vault.shapes) == 201
    asked = digests_asked(vault, monkeypatch)
    decoy = "nowhere" + " horse battery"
    words = "abcdefgh ijkl mnopqrst uvw correct horses battery (some) code = values; "
    text = words * 3000 + decoy + " " + secret + " " + "a b c d e f 0 1 2 3 " * 3000
    assert [f.value for f in scan(text, vault=vault, config=VAULT_ONLY)] == [secret]
    assert sorted(value for value in asked if " " in value) == [secret, secret, decoy]


def test_scan_stays_fast_with_many_long_registered_values_that_hold_separators(vault):
    passphrases = [" ".join(["word%d" % n] * n) for n in range(2, 60)]
    pasted = "\n".join("line %04d of a pasted credentials file" % n for n in range(120))
    vault.add_many([*passphrases, pasted])
    text = "plain words and (some) code = values; " * 6000 + pasted + " and " + passphrases[3] + " 1 2 3 4" * 20000
    started = time.perf_counter()
    findings = scan(text, vault=vault, config=VAULT_ONLY)
    assert time.perf_counter() - started < 2.0
    assert [f.value for f in findings] == [pasted, passphrases[3]]
