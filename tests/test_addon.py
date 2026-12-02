import gzip
import io
import json
import os
import re
import stat
import zlib
from pathlib import Path

import pytest
from typing import Optional
from mitmproxy import http
from mitmproxy.test import tflow, tutils
from mitmproxy.websocket import Opcode, WebSocketData, WebSocketMessage

import keyfence.addon as addon_module
import keyfence.streaming as streaming_module
from keyfence.addon import ENV_VAULT_VAR, MAPPING_KEY, STREAMED_KEY, KeyFence
from keyfence.detectors import ScanReport
from keyfence.vault import Vault

KEY = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
BODY = json.dumps({"messages": [{"role": "user", "content": f"my token is {KEY} ok"}]}).encode()


def make_flow(body=BODY, host="api.openai.com", path=b"/v1/chat/completions?x=1"):
    return tflow.tflow(req=tutils.treq(host=host, method=b"POST", path=path, content=body))


def make_response_flow(mapping, headers, body=b""):
    flow = make_flow()
    flow.metadata[MAPPING_KEY] = mapping
    flow.response = tutils.tresp(
        headers=http.Headers([(k.encode(), v.encode()) for k, v in headers.items()]),
        content=body)
    return flow


@pytest.fixture
def guard(write_config):
    def _make(mode="redact", extra=""):
        write_config(f"mode: {mode}\n{extra}")
        kf = KeyFence()
        kf.load(None)
        return kf
    return _make


def test_package_import_declares_the_addon_and_touches_no_files(home):
    assert len(addon_module.addons) == 1 and isinstance(addon_module.addons[0], KeyFence)
    assert addon_module.addons[0].config is None and addon_module.addons[0].vault is None
    assert not (home / "vault.json").exists()


@pytest.mark.parametrize("module_name", ["__mitmproxy_script__.addon", "__mitmproxy_addon__.addon", "addon"])
def test_addon_is_declared_whatever_the_loader_names_the_module(home, write_config, module_name):
    import importlib.util
    write_config("mode: block\n")
    spec = importlib.util.spec_from_file_location(module_name, addon_module.__file__)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert len(module.addons) == 1 and type(module.addons[0]).__name__ == "KeyFence"
    assert not (home / "vault.json").exists()
    module.addons[0].load(None)
    assert module.addons[0].config.mode == "block" and (home / "vault.json").exists()


def test_probe_host_is_answered_by_the_addon_and_never_forwarded(guard):
    from keyfence import __version__
    kf = guard("block")
    flow = make_flow(body=b"", host=addon_module.PROBE_HOST, path=b"/")
    kf.request(flow)
    assert flow.response.status_code == 200
    assert json.loads(flow.response.get_text()) == {"keyfence": __version__, "mode": "block", "hosts": len(kf.config.hosts)}
    assert kf.stats["scanned"] == 0


def test_request_before_load_sets_up_lazily(home, write_config):
    write_config("mode: block\n")
    kf = KeyFence()
    flow = make_flow()
    kf.request(flow)
    assert flow.response.status_code == 403 and kf.config.mode == "block"


def test_request_fails_closed_when_setup_fails(home, write_config, caplog):
    write_config("mode: redact\n")
    (home / "vault.json").write_text("x")
    kf = KeyFence()
    flow = make_flow(body=b"", host=addon_module.PROBE_HOST, path=b"/")
    with caplog.at_level("ERROR", logger="keyfence"):
        kf.request(flow)
    assert flow.response.status_code == 403 and "failing closed" in caplog.text
    assert kf.stats["errors"] == 1


def test_load_logs_summary_at_warning_level(home, write_config, caplog):
    from keyfence import __version__
    write_config("mode: redact\n")
    with caplog.at_level("WARNING", logger="keyfence"):
        KeyFence().load(None)
    assert [record.levelname for record in caplog.records] == ["WARNING"]
    assert f"keyfence {__version__}: mode=redact | " in caplog.text
    assert "hosts monitored" in caplog.text and "rules" in caplog.text and "vault with 0 secret(s)" in caplog.text


def test_unmonitored_host_is_ignored(guard):
    kf = guard()
    flow = make_flow(host="example.com")
    kf.request(flow)
    assert flow.request.content == BODY
    assert kf.stats["scanned"] == 0


def test_empty_body_is_ignored(guard):
    kf = guard()
    flow = make_flow(body=b"")
    kf.request(flow)
    assert kf.stats["scanned"] == 0


def test_clean_body_passes_untouched(guard):
    kf = guard()
    flow = make_flow(body=b'{"content":"explain entropy"}')
    kf.request(flow)
    assert flow.request.content == b'{"content":"explain entropy"}'
    assert kf.stats == {"scanned": 1, "findings": 0, "suppressed": 0, "blocked": 0, "errors": 0, "canaries": 0}


def test_redact_mode(guard, home):
    kf = guard("redact")
    flow = make_flow()
    kf.request(flow)
    text = flow.request.get_text()
    assert KEY not in text
    assert "[REDACTED:github-token]" in text
    assert flow.response is None
    assert MAPPING_KEY not in flow.metadata
    entry = json.loads((home / "audit.log").read_text().splitlines()[-1])
    assert entry["host"] == "api.openai.com"
    assert entry["path"] == "/v1/chat/completions"
    assert entry["count"] == 1
    assert entry["findings"][0]["kind"] == "github-token"
    assert entry["findings"][0]["key"] == "content"
    assert KEY not in (home / "audit.log").read_text()


def test_audit_log_caps_previews(guard, home, monkeypatch):
    monkeypatch.setattr(addon_module, "AUDIT_PREVIEW_LIMIT", 1)
    kf = guard("redact")
    other = "sk-proj-Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv"
    kf.request(make_flow(body=f"{KEY} {other}".encode()))
    entry = json.loads((home / "audit.log").read_text().splitlines()[-1])
    assert entry["count"] == 2
    assert len(entry["findings"]) == 1


def test_audit_log_shows_at_most_two_characters_of_a_short_secret(guard, home):
    secret = "Zq8xK2mP9vL4"
    Vault().add(secret)
    kf = guard("redact")
    kf.request(make_flow(body=json.dumps({"content": f"my token is {secret}"}).encode()))
    text = (home / "audit.log").read_text()
    entry = json.loads(text.splitlines()[-1])
    finding = next(f for f in entry["findings"] if f["kind"] == "vault")
    assert finding["key"] == "content"
    assert secret not in text
    assert sum(finding["preview"].count(c) for c in set(secret)) <= 2


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_audit_log_is_private_from_the_first_moment_it_exists(guard, home, monkeypatch):
    modes_at_chmod = []
    chmod = os.chmod

    def watching_chmod(path, mode, *args, **kwargs):
        if Path(path) == home / "audit.log":
            modes_at_chmod.append(stat.S_IMODE(Path(path).stat().st_mode))
        return chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "chmod", watching_chmod)
    kf = guard("redact")
    kf.request(make_flow())
    assert stat.S_IMODE((home / "audit.log").stat().st_mode) == 0o600
    assert modes_at_chmod in ([], [0o600])


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_audit_log_mode_goes_on_the_open_handle_and_never_on_the_path(guard, home, monkeypatch):
    log = home / "audit.log"
    log.write_text("")
    log.chmod(0o644)
    seen = []
    fchmod = os.fchmod
    chmod = os.chmod

    def watching_fchmod(fd, mode, *args, **kwargs):
        seen.append((os.fstat(fd).st_ino, mode))
        return fchmod(fd, mode, *args, **kwargs)

    def refusing_chmod(path, mode, *args, **kwargs):
        if Path(path) == log:
            raise AssertionError(f"the audit log mode went on the path {path}, not on the handle")
        return chmod(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "fchmod", watching_fchmod)
    monkeypatch.setattr(os, "chmod", refusing_chmod)
    guard("redact").request(make_flow())
    assert [(ino, mode) for ino, mode in seen if ino == log.stat().st_ino] == [(log.stat().st_ino, 0o600)]
    assert stat.S_IMODE(log.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_audit_log_still_gets_its_mode_on_a_python_without_fchmod(guard, home, monkeypatch):
    monkeypatch.delattr(os, "fchmod")
    log = home / "audit.log"
    guard("redact").request(make_flow())
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    assert len(log.read_text().splitlines()) == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_audit_log_left_world_readable_by_an_older_version_is_tightened(guard, home):
    log = home / "audit.log"
    log.write_text("")
    log.chmod(0o644)
    guard("redact").request(make_flow())
    assert stat.S_IMODE(log.stat().st_mode) == 0o600
    assert len(log.read_text().splitlines()) == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_audit_log_is_left_alone_when_the_mode_cannot_be_set(guard, home, caplog, monkeypatch):
    log = home / "audit.log"
    log.write_text("")
    log.chmod(0o644)
    fchmod = os.fchmod

    def refusing_fchmod(fd, mode, *args, **kwargs):
        if os.fstat(fd).st_ino == log.stat().st_ino:
            raise OSError(1, "Operation not permitted")
        return fchmod(fd, mode, *args, **kwargs)

    monkeypatch.setattr(os, "fchmod", refusing_fchmod)
    with caplog.at_level("WARNING", logger="keyfence"):
        guard("redact").request(make_flow())
    assert "could not write audit log" in caplog.text
    assert log.read_text() == ""


def test_redaction_adds_notice_to_system_prompt(guard):
    kf = guard("redact")
    body = json.dumps({"system": "sys", "messages": [{"role": "user", "content": f"key {KEY}"}]}).encode()
    flow = make_flow(body=body, host="api.anthropic.com")
    kf.request(flow)
    out = json.loads(flow.request.get_text())
    assert "keyfence" in out["system"]
    assert "[REDACTED:github-token]" in out["messages"][0]["content"]


def test_lone_surrogate_body_with_notice_is_redacted_and_sent(guard):
    kf = guard("redact")
    body = (
        '{"model":"m","system":"s","messages":[{"role":"user","content":'
        '"truncated emoji \\ud83d then key ' + KEY + '"}]}'
    ).encode()
    flow = make_flow(body=body, host="api.anthropic.com")
    kf.request(flow)
    assert flow.response is None
    sent = flow.request.content
    sent.decode("utf-8")
    assert KEY.encode() not in sent
    assert b"[REDACTED:github-token]" in sent
    assert b"\\ud83d" in sent
    assert "keyfence" in json.loads(sent)["system"]


@pytest.mark.parametrize("mode, promise", [("redact", "not restored"), ("placeholder", "restored automatically")])
def test_notice_follows_the_configured_mode(guard, mode, promise):
    kf = guard(mode)
    body = json.dumps({"system": "sys", "messages": [{"role": "user", "content": f"key {KEY}"}]}).encode()
    flow = make_flow(body=body, host="api.anthropic.com")
    kf.request(flow)
    assert promise in json.loads(flow.request.get_text())["system"]


def test_notice_takes_its_shape_from_the_request_path(guard):
    kf = guard("redact")
    body = json.dumps({"messages": [{"role": "user", "content": [{"text": f"key {KEY}"}]}]}).encode()
    flow = make_flow(body=body, host="bedrock-runtime.us-east-1.amazonaws.com", path=b"/model/x/converse")
    flow.request.headers["authorization"] = "Bearer abc"
    kf.request(flow)
    out = json.loads(flow.request.get_text())
    assert out["system"][0]["text"].startswith("Note from keyfence")
    assert "[REDACTED:github-token]" in out["messages"][0]["content"][0]["text"]


def test_notice_can_be_disabled(guard):
    kf = guard("redact", "notice: false\n")
    body = json.dumps({"system": "sys", "messages": [{"role": "user", "content": f"key {KEY}"}]}).encode()
    flow = make_flow(body=body, host="api.anthropic.com")
    kf.request(flow)
    assert json.loads(flow.request.get_text())["system"] == "sys"


def test_clean_request_gets_no_notice(guard):
    kf = guard("redact")
    body = json.dumps({"system": "sys", "messages": []}).encode()
    flow = make_flow(body=body, host="api.anthropic.com")
    kf.request(flow)
    assert flow.request.content == body


def test_audit_mode_logs_and_changes_nothing(guard, home, caplog):
    kf = guard("audit")
    flow = make_flow()
    with caplog.at_level("WARNING", logger="keyfence"):
        kf.request(flow)
    assert flow.request.content == BODY
    assert flow.response is None and MAPPING_KEY not in flow.metadata
    assert "AUDIT -> api.openai.com: 1 secret(s) sent unchanged" in caplog.text
    entry = json.loads((home / "audit.log").read_text().splitlines()[-1])
    assert entry["mode"] == "audit" and entry["findings"][0]["kind"] == "github-token"


@pytest.mark.parametrize("separator", ["\u2028", "\u2029", "\u0085"])
def test_audit_entry_with_a_separator_in_a_finding_key_stays_one_ascii_line(guard, home, separator):
    kf = guard("audit")
    body = json.dumps({f"note{separator}x": f"token: {KEY}"}, ensure_ascii=False).encode()
    flow = make_flow(body=body)
    flow.request.headers["content-type"] = "application/json; charset=utf-8"
    kf.request(flow)
    text = (home / "audit.log").read_text(encoding="utf-8")
    lines = text.splitlines()
    assert len(lines) == 1
    assert lines[0].isascii()
    assert json.loads(lines[0])["findings"][0]["key"] == f"note{separator}x"


def test_redact_covers_a_key_that_follows_an_unterminated_pem_header(guard):
    import base64
    import random
    import textwrap
    lines = textwrap.wrap(base64.b64encode(random.Random(7).randbytes(1190)).decode(), 64)
    payload = (
        "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n"
        "-----BEGIN PRIVATE KEY-----\nMIIEpAIBAAKCAQEAdecoy\n-----END PRIVATE KEY-----\n"
    )
    kf = guard("redact", "scan:\n  entropy: false\n")
    flow = make_flow(body=json.dumps({"content": payload}).encode())
    kf.request(flow)
    out = json.loads(flow.request.get_text())["content"]
    assert out == "[REDACTED:pem-private-key]\n"
    assert not any(line in out for line in lines)


def test_injected_config_and_vault_are_not_reloaded(home, write_config):
    from keyfence.config import Config
    write_config("mode: block\n")
    cfg = Config(mode="redact", audit_log=home / "demo-audit.log")
    vault = Vault(path=home / "other.json")
    kf = KeyFence(config=cfg, vault=vault)
    (home / "config.yaml").write_text("mode: block\n")
    os.utime(home / "config.yaml", (5, 5))
    flow = make_flow()
    kf.request(flow)
    assert flow.response is None and "[REDACTED:github-token]" in flow.request.get_text()
    assert (home / "demo-audit.log").exists()


def test_block_mode(guard):
    kf = guard("block")
    flow = make_flow()
    kf.request(flow)
    assert flow.response.status_code == 403
    payload = json.loads(flow.response.get_text())
    assert payload["error"]["type"] == "keyfence_blocked"
    assert "github-token" in payload["error"]["message"]
    assert kf.stats["blocked"] == 1


BEDROCK = "bedrock-runtime.us-east-1.amazonaws.com"
SIGV4 = "AWS4-HMAC-SHA256 Credential=EXAMPLE/20260924/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-date, Signature=0f1e"
SIGV4A = "AWS4-ECDSA-P256-SHA256 Credential=EXAMPLE/20260924/bedrock/aws4_request, SignedHeaders=host, Signature=3045"


def signed_flow(body=BODY, authorization=SIGV4, path=b"/model/anthropic.claude/invoke"):
    flow = make_flow(body=body, host=BEDROCK, path=path)
    if authorization:
        flow.request.headers["authorization"] = authorization
    return flow


@pytest.mark.parametrize("mode", ["redact", "placeholder"])
@pytest.mark.parametrize("authorization", [SIGV4, SIGV4A])
def test_sigv4_signed_request_with_a_secret_is_blocked_instead_of_rewritten(guard, home, mode, authorization):
    kf = guard(mode)
    flow = signed_flow(authorization=authorization)
    kf.request(flow)
    assert flow.response.status_code == 403
    message = json.loads(flow.response.get_text())["error"]["message"]
    assert "SigV4" in message and "github-token" in message
    assert flow.request.content == BODY and MAPPING_KEY not in flow.metadata
    assert kf.stats["blocked"] == 1
    assert json.loads((home / "audit.log").read_text().splitlines()[-1])["host"] == BEDROCK


def test_presigned_url_counts_as_signed(guard):
    kf = guard("redact")
    flow = signed_flow(authorization=None,
                       path=b"/model/x/invoke?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=0f1e")
    kf.request(flow)
    assert flow.response.status_code == 403 and "SigV4" in flow.response.get_text()


def test_unsigned_request_to_bedrock_is_still_redacted(guard):
    kf = guard("redact")
    flow = signed_flow(authorization="Bearer bedrock-api-key-example")
    kf.request(flow)
    assert flow.response is None
    assert "[REDACTED:github-token]" in flow.request.get_text()


def test_sigv4_signed_request_in_audit_mode_passes_unchanged(guard):
    kf = guard("audit")
    flow = signed_flow()
    kf.request(flow)
    assert flow.response is None and flow.request.content == BODY


def test_clean_sigv4_signed_request_passes_untouched(guard):
    kf = guard("redact")
    body = b'{"messages":[{"role":"user","content":"explain entropy"}]}'
    flow = signed_flow(body=body)
    kf.request(flow)
    assert flow.response is None and flow.request.content == body
    assert kf.stats["blocked"] == 0


TOKEN_RE = re.compile(r"<<SECRET_[0-9a-f]{10}>>")


def test_placeholder_mode_sets_mapping_and_identity_encoding(guard):
    kf = guard("placeholder")
    other = "sk-proj-Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv"
    flow = make_flow(body=f"first {KEY} then {other}".encode())
    kf.request(flow)
    text = flow.request.get_text()
    tokens = TOKEN_RE.findall(text)
    assert len(tokens) == 2 and tokens[0] != tokens[1]
    assert text == f"first {tokens[0]} then {tokens[1]}"
    assert flow.metadata[MAPPING_KEY] == {tokens[0]: KEY, tokens[1]: other}
    assert flow.request.headers["accept-encoding"] == "identity"


def test_placeholders_are_deterministic_across_requests_and_order(guard, home):
    kf = guard("placeholder")
    other = "sk-proj-Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv"
    first = make_flow(body=f"{KEY} {other}".encode())
    second = make_flow(body=f"{other} then {KEY} and {KEY}".encode())
    kf.request(first)
    kf.request(second)
    inverse = {v: k for k, v in first.metadata[MAPPING_KEY].items()}
    assert second.request.get_text() == f"{inverse[other]} then {inverse[KEY]} and {inverse[KEY]}"
    restarted = KeyFence()
    third = make_flow(body=KEY.encode())
    restarted.request(third)
    assert third.request.get_text() == inverse[KEY]


def test_placeholder_collisions_get_longer_ids(guard, monkeypatch):
    kf = guard("placeholder")
    digests = {KEY: "a" * 10 + "bb" + "0" * 52, "sk-proj-Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv": "a" * 10 + "cc" + "0" * 52}
    monkeypatch.setattr(kf.vault, "placeholder_digest", lambda value: digests[value])
    flow = make_flow(body=f"{KEY} sk-proj-Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv".encode())
    kf.request(flow)
    mapping = flow.metadata[MAPPING_KEY]
    assert set(mapping) == {"<<SECRET_" + "a" * 10 + ">>", "<<SECRET_" + "a" * 10 + "bb>>"}
    assert set(mapping.values()) == set(digests)


def test_canary_is_logged_and_audited(guard, home, caplog):
    Vault().add_canary("canary-value-0123456789", "/work/.env")
    kf = guard("redact")
    flow = make_flow(body=b"INTERNAL_API_TOKEN=canary-value-0123456789")
    with caplog.at_level("WARNING", logger="keyfence"):
        kf.request(flow)
    assert "CANARY tripped" in caplog.text and "/work/.env" in caplog.text
    assert flow.request.get_text() == "INTERNAL_API_TOKEN=[REDACTED:canary]"
    entry = json.loads((home / "audit.log").read_text().splitlines()[-1])
    assert entry["findings"][0] == {"kind": "canary", "preview": "*" * 23, "key": None, "label": "/work/.env"}
    assert kf.stats["canaries"] == 1


def test_proxy_start_persists_vault_salt(guard, home):
    guard("redact")
    assert (home / "vault.json").exists()


def test_detector_crash_fails_closed(guard, monkeypatch):
    kf = guard("redact")

    def boom(*_args, **_kwargs):
        raise RuntimeError("simulated detector crash")

    monkeypatch.setattr(addon_module, "scan_report", boom)
    flow = make_flow()
    kf.request(flow)
    assert flow.response.status_code == 403
    assert "internal error" in json.loads(flow.response.get_text())["error"]["message"]
    assert kf.stats["errors"] == 1


def test_vault_is_reloaded_when_file_changes(guard, home):
    kf = guard("redact")
    Vault().add("senha-interna-sem-formato-2026")
    os.utime(home / "vault.json", (1, 1))
    flow = make_flow(body=b"the password is senha-interna-sem-formato-2026")
    kf.request(flow)
    assert "[REDACTED:vault]" in flow.request.get_text()


def test_env_vault_is_merged(guard, home, monkeypatch):
    main = Vault()
    main.add("main-vault-secret-value")
    env_vault = Vault(path=home / "env.json", salt=main.salt)
    env_vault.add("env-only-secret-value")
    monkeypatch.setenv(ENV_VAULT_VAR, str(env_vault.path))
    kf = guard("redact")
    assert kf.vault.count() == 2
    assert not env_vault.path.exists() and not env_vault.lock_path.exists()
    main.add("later-secret-value-3")
    os.utime(home / "vault.json", (1, 1))
    kf._maybe_reload_vault()
    assert kf.vault.count() == 3 and kf.vault.contains("env-only-secret-value")
    flow = make_flow(body=b"x=env-only-secret-value y=main-vault-secret-value")
    kf.request(flow)
    assert flow.request.get_text() == "x=[REDACTED:vault] y=[REDACTED:vault]"


def test_secret_added_during_exec_on_a_fresh_machine_keeps_the_proxy_working(guard, home, monkeypatch):
    from keyfence.runner import build_env_vault
    assert not (home / "vault.json").exists()
    env_vault = build_env_vault({"OPENAI_API_KEY": "sk-proj-Zq8vLm3pR7tYw2Kd9Xc4Bn6"})
    monkeypatch.setenv(ENV_VAULT_VAR, str(env_vault.path))
    kf = guard("redact")
    Vault().add("added-during-the-session-1")
    os.utime(home / "vault.json", (1, 1))
    flow = make_flow(body=b"x=added-during-the-session-1 y=sk-proj-Zq8vLm3pR7tYw2Kd9Xc4Bn6")
    kf.request(flow)
    assert flow.response is None
    assert flow.request.get_text() == "x=[REDACTED:vault] y=[REDACTED:vault]"


def test_missing_env_vault_is_ignored(guard, home, monkeypatch):
    monkeypatch.setenv(ENV_VAULT_VAR, str(home / "missing.json"))
    assert guard().vault.count() == 0


def test_responseheaders_streams_when_nothing_to_restore(guard):
    kf = guard()
    flow = make_flow()
    flow.response = tutils.tresp()
    kf.responseheaders(flow)
    assert flow.response.stream is True


def test_responseheaders_ignores_missing_response(guard):
    kf = guard()
    flow = make_flow()
    flow.response = None
    kf.responseheaders(flow)


def test_responseheaders_installs_sse_restorer(guard):
    kf = guard("placeholder")
    flow = make_response_flow({"<<SECRET_1>>": KEY}, {"content-type": "text/event-stream"})
    kf.responseheaders(flow)
    assert callable(flow.response.stream)
    assert flow.metadata[STREAMED_KEY]
    event = b'data: {"delta":{"text":"use <<SECRET_1>>"}}\n\n'
    out = b"".join(flow.response.stream(event) + flow.response.stream(b""))
    assert KEY.encode() in out


def test_responseheaders_buffers_compressed_sse(guard):
    kf = guard("placeholder")
    flow = make_response_flow(
        {"<<SECRET_1>>": KEY},
        {"content-type": "text/event-stream", "content-encoding": "gzip"})
    kf.responseheaders(flow)
    assert flow.response.stream is False
    assert STREAMED_KEY not in flow.metadata


def test_response_restores_buffered_json(guard):
    kf = guard("placeholder")
    flow = make_response_flow(
        {"<<SECRET_1>>": KEY}, {"content-type": "application/json"},
        body=b'{"content":"echo <<SECRET_1>>"}')
    kf.response(flow)
    assert flow.response.get_text() == f'{{"content":"echo {KEY}"}}'


def test_buffered_sse_restores_split_placeholders(guard):
    kf = guard("placeholder")
    body = (b'data: {"delta":{"text":"gz key <<SEC"}}\n\n'
            b'data: {"delta":{"text":"RET_1>> end"}}\n\n')
    flow = make_response_flow(
        {"<<SECRET_1>>": KEY},
        {"content-type": "text/event-stream", "content-encoding": "gzip"}, body=body)
    kf.responseheaders(flow)
    assert flow.response.stream is False
    kf.response(flow)
    assert KEY.encode() in flow.response.content and b"<<SEC" not in flow.response.content


def test_config_is_reloaded_when_file_changes(guard, home, write_config):
    kf = guard("redact")
    write_config("mode: block\n")
    os.utime(home / "config.yaml", (1, 1))
    flow = make_flow()
    kf.request(flow)
    assert flow.response is not None and flow.response.status_code == 403


def test_invalid_config_reload_keeps_previous(guard, home, write_config, caplog):
    kf = guard("redact")
    write_config("mode: nonsense\n")
    os.utime(home / "config.yaml", (2, 2))
    flow = make_flow()
    with caplog.at_level("ERROR", logger="keyfence"):
        kf.request(flow)
    assert "config reload failed" in caplog.text
    assert kf.config.mode == "redact" and "[REDACTED:github-token]" in flow.request.get_text()


def test_corrupted_vault_stops_startup_with_a_message(home, write_config, monkeypatch, capsys):
    write_config("mode: redact\n")
    (home / "vault.json").write_text("x")
    kf = KeyFence()
    with pytest.raises(addon_module.VaultError) as exc:
        kf._setup()
    assert "keyfence import" in str(exc.value)
    monkeypatch.setattr(addon_module.os, "_exit", lambda code: (_ for _ in ()).throw(SystemExit(code)))
    with pytest.raises(SystemExit) as stop:
        kf.load(None)
    assert stop.value.code == 1
    err = capsys.readouterr().err
    assert err.startswith("keyfence: ") and "Traceback" not in err


def test_missing_or_empty_config_keeps_previous(guard, home, write_config, caplog):
    kf = guard("block", 'extra_hosts: ["example.test"]\n')
    (home / "config.yaml").write_text("")
    os.utime(home / "config.yaml", (3, 3))
    flow = make_flow(host="example.test")
    with caplog.at_level("WARNING", logger="keyfence"):
        kf.request(flow)
    assert flow.response is not None and flow.response.status_code == 403
    assert "missing or empty" in caplog.text
    (home / "config.yaml").unlink()
    second = make_flow(host="example.test")
    kf.request(second)
    assert second.response is not None and second.response.status_code == 403
    assert kf.config.mode == "block"


def test_response_skips_when_streamed_or_unmapped(guard):
    kf = guard("placeholder")
    flow = make_response_flow({"<<SECRET_1>>": KEY}, {}, body=b"<<SECRET_1>>")
    flow.metadata[STREAMED_KEY] = True
    kf.response(flow)
    assert flow.response.get_text() == "<<SECRET_1>>"

    plain = make_flow()
    plain.response = tutils.tresp(content=b"<<SECRET_1>>")
    kf.response(plain)
    assert plain.response.get_text() == "<<SECRET_1>>"

    empty = make_response_flow({"<<SECRET_1>>": KEY}, {}, body=b"")
    kf.response(empty)
    assert empty.response.get_text() == ""


def test_audit_log_failure_is_logged_not_raised(guard, home, caplog, monkeypatch):
    kf = guard("redact", f"audit_log: {home / 'nope' / 'audit.log'}\n")
    real_mkdir = addon_module.Path.mkdir

    def failing_mkdir(self, *args, **kwargs):
        if self.name == "nope":
            raise OSError("read-only")
        return real_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(addon_module.Path, "mkdir", failing_mkdir)
    with caplog.at_level("WARNING", logger="keyfence"):
        kf.request(make_flow())
    assert "audit log" in caplog.text


HOST = "db.internal.example.com"
RANDOM = "Zq8xK2mP9vL4nR7tW3yB6cF1dH5jXw2Kp"


def test_ignored_value_is_neither_blocked_nor_audited_and_never_written_in_clear(guard, home, caplog):
    Vault().add(HOST)
    kf = guard("block", f"ignore_values:\n  - {HOST}\n")
    assert kf.ignore.value_count == 1
    clean = make_flow(body=json.dumps({"content": f"connect to {HOST}"}).encode())
    with caplog.at_level("INFO", logger="keyfence"):
        kf.request(clean)
    assert clean.response is None
    assert kf.stats["suppressed"] == 1 and kf.stats["findings"] == 0 and kf.stats["blocked"] == 0
    assert "1 finding(s) ignored by config for api.openai.com" in caplog.text
    assert not (home / "audit.log").exists()
    mixed = make_flow(body=json.dumps({"content": f"{HOST} and {KEY}"}).encode())
    kf.request(mixed)
    assert mixed.response.status_code == 403
    entry = json.loads((home / "audit.log").read_text().splitlines()[-1])
    assert entry["count"] == 1 and entry["suppressed"] == 1
    assert entry["findings"] == [{"kind": "github-token", "preview": "gh…89 (40 chars)", "key": "content"}]
    assert HOST not in (home / "audit.log").read_text()
    assert HOST not in (home / "vault.json").read_text()


def test_audit_entry_omits_suppressed_when_nothing_was_ignored(guard, home):
    kf = guard("redact", f"ignore_values:\n  - {HOST}\n")
    kf.request(make_flow())
    entry = json.loads((home / "audit.log").read_text().splitlines()[-1])
    assert "suppressed" not in entry and entry["count"] == 1


def test_ignored_key_uses_the_json_key_of_the_finding(guard):
    kf = guard("block", "ignore_keys:\n  - db_host\n")
    body = json.dumps({"DB_HOST": RANDOM, "content": "hello"}).encode()
    allowed = make_flow(body=body)
    kf.request(allowed)
    assert allowed.response is None and kf.stats["suppressed"] == 1
    blocked = make_flow(body=json.dumps({"other": RANDOM}).encode())
    kf.request(blocked)
    assert blocked.response.status_code == 403


def test_ignore_lists_are_rebuilt_on_config_and_vault_reload(guard, home, write_config, caplog):
    Vault().add(HOST)
    kf = guard("block")
    blocked = make_flow(body=f"host {HOST}".encode())
    kf.request(blocked)
    assert blocked.response.status_code == 403
    write_config(f"mode: block\nignore_values: [{HOST}]\n")
    os.utime(home / "config.yaml", (1, 1))
    allowed = make_flow(body=f"host {HOST}".encode())
    with caplog.at_level("INFO", logger="keyfence"):
        kf.request(allowed)
    assert allowed.response is None
    assert "config reloaded: mode=block | " in caplog.text and "ignoring 0 key(s), 1 value(s)" in caplog.text
    Vault().add("another-secret-value-2026")
    os.utime(home / "vault.json", (1, 1))
    again = make_flow(body=f"host {HOST} and another-secret-value-2026".encode())
    kf.request(again)
    assert again.response.status_code == 403
    assert kf.vault.count() == 2 and kf.ignore.value_count == 1
    assert json.loads((home / "audit.log").read_text().splitlines()[-1])["suppressed"] == 1


def test_injected_config_carries_its_ignore_lists(home):
    from keyfence.config import Config
    vault = Vault(path=home / "other.json")
    vault.add(HOST)
    cfg = Config(mode="block", ignore_values=[HOST], audit_log=home / "demo-audit.log")
    kf = KeyFence(config=cfg, vault=vault)
    flow = make_flow(body=f"host {HOST}".encode())
    kf.request(flow)
    assert flow.response is None and kf.stats["suppressed"] == 1


ESCAPED_SECRET = "senha-do-postgres-producao-2026"


def test_redact_keeps_json_valid_next_to_escapes(guard):
    Vault().add(ESCAPED_SECRET)
    kf = guard("redact")
    body = json.dumps({"content": "prefix\t" + KEY + "\n" + ESCAPED_SECRET + " end", "note": "caf\u00e9 " + KEY}).encode()
    flow = make_flow(body=body)
    kf.request(flow)
    out = json.loads(flow.request.get_text())
    assert re.fullmatch(r"prefix\t\[REDACTED:github-token\]\n\[REDACTED:vault\] end", out["content"])
    assert re.fullmatch(r"caf\u00e9 \[REDACTED:github-token\]", out["note"])
    assert flow.response is None and kf.stats["errors"] == 0


def test_placeholder_keeps_json_valid_and_restores_next_to_escapes(guard):
    kf = guard("placeholder")
    flow = make_flow(body=json.dumps({"content": "line\n" + KEY + "\tend"}).encode())
    kf.request(flow)
    out = json.loads(flow.request.get_text())
    token = next(iter(flow.metadata[MAPPING_KEY]))
    assert out["content"] == f"line\n{token}\tend"
    flow.response = tutils.tresp(headers=http.Headers([(b"content-type", b"application/json")]),
                                 content=json.dumps({"text": f"use {token} now"}).encode())
    kf.response(flow)
    assert json.loads(flow.response.get_text())["text"] == f"use {KEY} now"


def test_a_replacement_inside_an_escape_is_widened_to_the_whole_escape(guard, monkeypatch):
    kf = guard("redact")
    text = '{"content": "caf\\u00e9 secret"}'
    start = text.index("00e9")
    finding = addon_module.Finding(kind="x", value="00e9 sec", start=start, end=start + 8)
    monkeypatch.setattr(addon_module, "scan_report", lambda *a, **k: ScanReport([finding]))
    flow = make_flow(body=text.encode())
    kf.request(flow)
    assert json.loads(flow.request.get_text())["content"] == "caf[REDACTED:x]ret"


def test_a_rewrite_that_would_break_the_json_fails_closed(guard, monkeypatch, caplog):
    kf = guard("redact")
    finding = addon_module.Finding(kind="x", value='{"con', start=0, end=5)
    monkeypatch.setattr(addon_module, "scan_report", lambda *a, **k: ScanReport([finding]))
    flow = make_flow(body=b'{"content": "abc"}')
    with caplog.at_level("ERROR", logger="keyfence"):
        kf.request(flow)
    assert flow.response.status_code == 403
    assert "breaking its JSON" in json.loads(flow.response.get_text())["error"]["message"]
    assert kf.stats["errors"] == 1 and "failing closed" in caplog.text


def test_non_json_bodies_are_spliced_as_before(guard):
    kf = guard("redact")
    flow = make_flow(body=("path C:\\temp\\" + KEY + " done").encode())
    kf.request(flow)
    assert flow.request.get_text() == "path C:\\temp\\[REDACTED:github-token] done"


def test_whole_escapes_leaves_spans_outside_escapes_alone():
    text = 'a\\nb\\u0041c'
    escapes = addon_module.json_escapes(text)
    assert escapes == ([1, 4], [3, 10])
    assert addon_module.whole_escapes(0, 1, escapes) == (0, 1)
    assert addon_module.whole_escapes(2, 3, escapes) == (1, 3)
    assert addon_module.whole_escapes(3, 6, escapes) == (3, 10)
    assert addon_module.whole_escapes(10, 11, escapes) == (10, 11)


def make_ws_flow(host="api.openai.com", path=b"/v1/realtime"):
    flow = tflow.tflow(req=tutils.treq(host=host, method=b"GET", path=path, content=b""))
    flow.websocket = WebSocketData()
    return flow


def send_frame(kf, flow, content, from_client=True, opcode=Opcode.TEXT):
    if isinstance(content, str):
        content = content.encode()
    message = WebSocketMessage(opcode, from_client, content)
    flow.websocket.messages.append(message)
    kf.websocket_message(flow)
    return message


def test_websocket_frame_to_monitored_host_is_redacted(guard, home, caplog):
    kf = guard("redact")
    flow = make_ws_flow()
    with caplog.at_level("WARNING", logger="keyfence"):
        message = send_frame(kf, flow, json.dumps({"text": f"my token is {KEY}"}))
    assert not message.dropped
    assert json.loads(message.text)["text"] == "my token is [REDACTED:github-token]"
    assert "REDACT -> api.openai.com: 1 secret(s) removed from a websocket frame" in caplog.text
    entry = json.loads((home / "audit.log").read_text().splitlines()[-1])
    assert entry["host"] == "api.openai.com" and entry["path"] == "/v1/realtime"
    assert entry["websocket"] is True and entry["findings"][0]["kind"] == "github-token"
    assert kf.stats["scanned"] == 1 and kf.stats["findings"] == 1


def test_websocket_frame_to_unmonitored_host_is_left_alone(guard):
    kf = guard("redact")
    message = send_frame(kf, make_ws_flow(host="example.com"), f"token {KEY}")
    assert message.text == f"token {KEY}" and kf.stats["scanned"] == 0


def test_clean_websocket_frame_passes_untouched(guard, home):
    kf = guard("redact")
    message = send_frame(kf, make_ws_flow(), "explain entropy")
    assert message.text == "explain entropy" and not message.dropped
    assert kf.stats["scanned"] == 1 and kf.stats["findings"] == 0
    assert not (home / "audit.log").exists()


def test_websocket_frame_in_block_mode_is_dropped(guard, caplog):
    kf = guard("block")
    with caplog.at_level("WARNING", logger="keyfence"):
        message = send_frame(kf, make_ws_flow(), f"token {KEY}")
    assert message.dropped and message.text == f"token {KEY}"
    assert kf.stats["blocked"] == 1
    assert "BLOCKED -> api.openai.com: 1 secret(s) in a websocket frame" in caplog.text


def test_websocket_frame_in_audit_mode_is_logged_unchanged(guard, home, caplog):
    kf = guard("audit")
    with caplog.at_level("WARNING", logger="keyfence"):
        message = send_frame(kf, make_ws_flow(), f"token {KEY}")
    assert not message.dropped and message.text == f"token {KEY}"
    assert "AUDIT -> api.openai.com: 1 secret(s) sent unchanged in a websocket frame" in caplog.text
    assert json.loads((home / "audit.log").read_text().splitlines()[-1])["websocket"] is True


def test_websocket_placeholders_are_restored_in_the_frames_that_come_back(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    sent = send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    token = next(iter(flow.metadata[MAPPING_KEY]))
    assert json.loads(sent.text)["text"] == f"use {token} now"
    back = send_frame(kf, flow, f"the key is {token}", from_client=False)
    assert back.text == f"the key is {KEY}" and not back.dropped


def test_a_placeholder_split_across_websocket_frames_is_restored(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    token = next(iter(flow.metadata[MAPPING_KEY]))
    pieces = ('{"cmd":"echo ', token[:9], token[9:], '"}')
    frames = [send_frame(kf, flow, json.dumps(
        {"type": "response.function_call_arguments.delta", "delta": piece}), from_client=False)
        for piece in pieces]
    joined = "".join(json.loads(frame.text)["delta"] for frame in frames)
    assert joined == '{"cmd":"echo ' + KEY + '"}'
    assert "<<SECRET" not in joined


def test_a_function_call_argument_delta_with_a_quote_in_the_value_stays_valid_json(guard):
    secret = "pa" + '"' + "ssword-value"
    Vault().add(secret)
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"the password is {secret} ok"}))
    token = next(iter(flow.metadata[MAPPING_KEY]))
    frames = [send_frame(kf, flow, json.dumps(
        {"type": "response.function_call_arguments.delta", "delta": piece}), from_client=False)
        for piece in ('{"cmd":"login ', token + '"}')]
    joined = "".join(json.loads(frame.text)["delta"] for frame in frames)
    assert json.loads(joined)["cmd"] == "login " + secret


def test_a_partial_that_never_completes_is_sent_out_by_the_next_frame(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    frames = [send_frame(kf, flow, json.dumps(
        {"type": "response.function_call_arguments.delta", "delta": piece}), from_client=False)
        for piece in ('{"cmd":"cat <<', 'EOF"}')]
    joined = "".join(json.loads(frame.text)["delta"] for frame in frames)
    assert joined == '{"cmd":"cat <<EOF"}'


SECOND = "ghp_" + "Zx9QwErTyUiOpAsDfGhJkLzXcVbNmQ1234567"


def test_a_placeholder_added_after_the_restorer_was_built_is_still_restored(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    send_frame(kf, flow, json.dumps({"type": "session.updated"}), from_client=False)
    send_frame(kf, flow, json.dumps({"text": f"and {SECOND} too"}))
    token = next(t for t, value in flow.metadata[MAPPING_KEY].items() if value == SECOND)
    back = send_frame(kf, flow, json.dumps({"delta": f"got {token}"}), from_client=False)
    assert json.loads(back.text)["delta"] == f"got {SECOND}"


def test_a_placeholder_used_as_a_json_key_in_a_websocket_frame_is_restored(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    token = next(iter(flow.metadata[MAPPING_KEY]))
    back = send_frame(kf, flow, json.dumps({token: "value"}), from_client=False)
    assert json.loads(back.text) == {KEY: "value"}


def test_a_placeholder_used_as_a_json_key_inside_a_list_is_restored(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    token = next(iter(flow.metadata[MAPPING_KEY]))
    back = send_frame(kf, flow, json.dumps({"items": [{token: "value"}]}), from_client=False)
    assert json.loads(back.text) == {"items": [{KEY: "value"}]}


def test_a_bare_json_string_websocket_frame_is_restored(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    token = next(iter(flow.metadata[MAPPING_KEY]))
    back = send_frame(kf, flow, json.dumps(f"the key is {token}"), from_client=False)
    assert json.loads(back.text) == f"the key is {KEY}"


def test_a_partial_does_not_move_into_another_items_delta(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))

    def delta(item_id, text):
        frame = {"type": "response.output_text.delta", "item_id": item_id,
                 "output_index": 0, "content_index": 0, "delta": text}
        return json.loads(send_frame(kf, flow, json.dumps(frame), from_client=False).text)["delta"]

    assert delta("item_a", "if a <") == "if a "
    assert delta("item_b", "hello") == "hello"
    assert delta("item_a", "b then") == "<b then"


def test_a_partial_is_not_carried_into_the_next_websocket_response(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    token = next(iter(flow.metadata[MAPPING_KEY]))

    def delta(text):
        frame = {"type": "response.output_text.delta", "output_index": 0,
                 "content_index": 0, "delta": text}
        return json.loads(send_frame(kf, flow, json.dumps(frame), from_client=False).text)["delta"]

    assert delta("see " + token[:9]) == "see "
    send_frame(kf, flow, json.dumps({"type": "response.done", "response": {"id": "r1"}}),
               from_client=False)
    assert delta("Hello") == "Hello"


def test_a_flow_is_still_serialisable_after_a_websocket_restore(guard):
    from mitmproxy import io as mio

    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    send_frame(kf, flow, json.dumps({"type": "response.output_text.delta", "output_index": 0,
                                     "content_index": 0, "delta": "a value"}), from_client=False)
    buffer = io.BytesIO()
    mio.FlowWriter(buffer).add(flow)
    assert len(buffer.getvalue()) > 100


@pytest.mark.parametrize("held", [False, True])
@pytest.mark.parametrize("delta", ['"\\ud83d x"', '1e400'])
def test_a_websocket_frame_that_cannot_be_written_back_passes_as_it_came(guard, held, delta):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    token = next(iter(flow.metadata[MAPPING_KEY]))
    if held:
        send_frame(kf, flow, json.dumps({"type": "response.output_text.delta",
                                         "delta": "a " + token[:9]}), from_client=False)
    raw = '{"type":"response.output_text.delta","delta":' + delta + '}'
    back = send_frame(kf, flow, raw, from_client=False)
    assert not back.dropped
    assert back.content == raw.encode()


def test_a_top_level_json_array_websocket_frame_is_restored(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    token = next(iter(flow.metadata[MAPPING_KEY]))
    back = send_frame(kf, flow, json.dumps(["jr", "ref", "topic", "event", {"k": token}]),
                      from_client=False)
    assert not back.dropped
    assert json.loads(back.text)[4] == {"k": KEY}


def test_a_frame_that_fails_does_not_glue_itself_to_the_next_one(guard, monkeypatch):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    real = streaming_module.SSERestorer._process

    def failing(self, event):
        real(self, event)
        raise RuntimeError("boom")

    monkeypatch.setattr(streaming_module.SSERestorer, "_process", failing)
    send_frame(kf, flow, json.dumps({"a": 1}), from_client=False)
    monkeypatch.setattr(streaming_module.SSERestorer, "_process", real)
    back = send_frame(kf, flow, json.dumps({"b": 2}), from_client=False)
    assert json.loads(back.text) == {"b": 2}


def test_a_websocket_frame_that_is_not_a_delta_keeps_its_own_characters(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    for text in ("if a <", "hello"):
        frame = {"type": "conversation.item.created",
                 "item": {"content": [{"type": "text", "text": text}]}}
        back = send_frame(kf, flow, json.dumps(frame), from_client=False)
        assert back.text == json.dumps(frame)


def test_a_websocket_frame_without_a_placeholder_passes_through_byte_for_byte(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY} now"}))
    for text in ('{"type": "session.updated"}', '{"type": "response.done"}'):
        back = send_frame(kf, flow, text, from_client=False)
        assert back.text == text and not back.dropped


def test_websocket_server_frames_are_untouched_without_a_mapping(guard):
    kf = guard("redact")
    flow = make_ws_flow()
    back = send_frame(kf, flow, "<<SECRET_1>> stays", from_client=False)
    assert back.text == "<<SECRET_1>> stays" and not back.dropped
    assert kf.stats["scanned"] == 0 and kf.stats["errors"] == 0


def test_binary_websocket_server_frames_pass_through_a_mapped_connection(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"use {KEY}"}))
    assert flow.metadata[MAPPING_KEY]
    audio = b"\x00\x01\x02 <<SECRET_1>> \xff"
    back = send_frame(kf, flow, audio, from_client=False, opcode=Opcode.BINARY)
    assert back.content == audio and not back.dropped and kf.stats["errors"] == 0


def test_binary_websocket_frames_are_not_scanned(guard):
    kf = guard("block")
    message = send_frame(kf, make_ws_flow(), KEY.encode(), opcode=Opcode.BINARY)
    assert not message.dropped and kf.stats["scanned"] == 0


def test_empty_websocket_frame_is_ignored(guard):
    kf = guard("redact")
    message = send_frame(kf, make_ws_flow(), "")
    assert not message.dropped and kf.stats["scanned"] == 0


def test_websocket_message_without_a_frame_is_ignored(guard):
    kf = guard("redact")
    flow = make_ws_flow()
    kf.websocket_message(flow)
    flow.websocket = None
    kf.websocket_message(flow)
    assert kf.stats["scanned"] == 0


def test_websocket_detector_crash_drops_the_frame(guard, monkeypatch, caplog):
    kf = guard("redact")

    def boom(*_args, **_kwargs):
        raise RuntimeError("simulated detector crash")

    monkeypatch.setattr(addon_module, "scan_report", boom)
    with caplog.at_level("ERROR", logger="keyfence"):
        message = send_frame(kf, make_ws_flow(), f"token {KEY}")
    assert message.dropped and kf.stats["errors"] == 1
    assert "failing closed" in caplog.text


def test_a_frame_rewrite_that_would_break_the_json_drops_the_frame(guard, monkeypatch, caplog):
    kf = guard("redact")
    finding = addon_module.Finding(kind="x", value='{"te', start=0, end=4)
    monkeypatch.setattr(addon_module, "scan_report", lambda *a, **k: ScanReport([finding]))
    with caplog.at_level("ERROR", logger="keyfence"):
        message = send_frame(kf, make_ws_flow(), '{"text": "abc"}')
    assert message.dropped and kf.stats["errors"] == 1
    assert "failing closed" in caplog.text


def test_running_turns_websocket_interception_back_on(guard, caplog):
    from mitmproxy.test import taddons
    kf = guard("redact")
    with taddons.context(kf) as tctx:
        tctx.options.websocket = False
        with caplog.at_level("WARNING", logger="keyfence"):
            kf.running()
        assert tctx.options.websocket is True
        assert "websocket interception was off" in caplog.text
        caplog.clear()
        kf.running()
        assert tctx.options.websocket is True and "websocket interception was off" not in caplog.text
PEM = ("-----BEGIN " + "PRIVATE KEY-----\n"
       "MIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEAyRt8QhOZ1vKcJf3m\n"
       "WqLd2sXn6TgB0pYzE7RuAiVj4H5DcNlKbW9FxUmPtQoHgZaSrYvEjDIwLnCkBxTe\n"
       "-----END " + "PRIVATE KEY-----")


def pem_flow(kf):
    flow = make_flow(body=json.dumps({"content": PEM}).encode())
    kf.request(flow)
    mapping = flow.metadata[MAPPING_KEY]
    token = next(t for t, value in mapping.items() if value == PEM)
    assert json.loads(flow.request.get_text())["content"] == token
    return flow, token


def test_placeholder_restores_a_pem_byte_for_byte_in_a_buffered_response(guard):
    kf = guard("placeholder")
    flow, token = pem_flow(kf)
    flow.response = tutils.tresp(headers=http.Headers([(b"content-type", b"application/json")]),
                                 content=json.dumps({"text": f"here:\n{token}\n"}).encode())
    kf.response(flow)
    assert json.loads(flow.response.get_text())["text"] == f"here:\n{PEM}\n"


def test_placeholder_restores_a_pem_byte_for_byte_in_a_streamed_response(guard):
    kf = guard("placeholder")
    flow, token = pem_flow(kf)
    flow.response = tutils.tresp(headers=http.Headers([(b"content-type", b"text/event-stream")]),
                                 content=b"")
    kf.responseheaders(flow)
    payload = {"type": "content_block_delta", "delta": {"type": "text_delta", "text": token}}
    event = f"data: {json.dumps(payload)}\n\n".encode()
    out = b"".join(flow.response.stream(event) + flow.response.stream(b""))
    assert json.loads(out.decode().split("data: ", 1)[1])["delta"]["text"] == PEM


def test_placeholder_restores_a_pem_inside_a_tool_call_arguments_string(guard):
    kf = guard("placeholder")
    flow, token = pem_flow(kf)
    body = {"choices": [{"message": {"tool_calls": [
        {"function": {"name": "write_file", "arguments": json.dumps({"key": token})}}]}}]}
    flow.response = tutils.tresp(headers=http.Headers([(b"content-type", b"application/json")]),
                                 content=json.dumps(body).encode())
    kf.response(flow)
    out = json.loads(flow.response.get_text())
    arguments = out["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    assert json.loads(arguments) == {"key": PEM}


def test_a_secret_nested_in_json_comes_back_with_its_newlines_still_escaped(guard):
    kf = guard("placeholder")
    arguments = json.dumps({"key": PEM})
    flow = make_flow(body=json.dumps({"content": arguments}).encode())
    kf.request(flow)
    mapping = flow.metadata[MAPPING_KEY]
    token, value = next(iter(mapping.items()))
    assert value == json.dumps(PEM)[1:-1]
    assert json.loads(json.loads(flow.request.get_text())["content"]) == {"key": token}
    flow.response = tutils.tresp(headers=http.Headers([(b"content-type", b"application/json")]),
                                 content=json.dumps({"choices": [{"message": {"tool_calls": [
                                     {"function": {"arguments": json.dumps({"key": token})}}]}}]}).encode())
    kf.response(flow)
    out = json.loads(flow.response.get_text())
    restored = out["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    assert json.loads(restored) == {"key": json.dumps(PEM)[1:-1]}


def test_ndjson_response_lines_stay_valid_json(guard):
    kf = guard("placeholder")
    flow, token = pem_flow(kf)
    lines = [json.dumps({"message": {"content": f"key {token}"}}), json.dumps({"done": True})]
    flow.response = tutils.tresp(headers=http.Headers([(b"content-type", b"application/x-ndjson")]),
                                 content=("\n".join(lines) + "\n").encode())
    kf.response(flow)
    out = flow.response.get_text().splitlines()
    assert json.loads(out[0])["message"]["content"] == f"key {PEM}"
    assert json.loads(out[1]) == {"done": True}


def test_a_response_body_that_is_not_json_gets_the_value_verbatim(guard):
    kf = guard("placeholder")
    flow, token = pem_flow(kf)
    flow.response = tutils.tresp(headers=http.Headers([(b"content-type", b"text/plain")]),
                                 content=f"the key is {token} ok".encode())
    kf.response(flow)
    assert flow.response.get_text() == f"the key is {PEM} ok"


def test_a_lone_surrogate_in_the_body_does_not_block_the_request(guard, home):
    Vault().add("senha-de-teste-para-medir-2026")
    kf = guard("redact")
    body = '{"content": "broken \\ud83d here senha-de-teste-para-medir-2026"}'
    flow = make_flow(body=body.encode())
    kf.request(flow)
    assert flow.response is None and kf.stats["errors"] == 0
    assert json.loads(flow.request.get_text())["content"] == "broken \ud83d here [REDACTED:vault]"


def test_a_placeholder_restored_in_a_json_websocket_frame_keeps_it_valid(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"key {PEM}"}))
    token = next(t for t, value in flow.metadata[MAPPING_KEY].items() if value == PEM)
    message = send_frame(kf, flow, json.dumps({"text": f"key {token}"}), from_client=False)
    assert json.loads(message.text)["text"] == f"key {PEM}"


def test_function_call_argument_deltas_in_websocket_frames_stay_valid_json(guard):
    kf = guard("placeholder")
    flow = make_ws_flow()
    send_frame(kf, flow, json.dumps({"text": f"key {PEM}"}))
    token = next(t for t, value in flow.metadata[MAPPING_KEY].items() if value == PEM)
    deltas = []
    for piece in ('{"cmd":"echo ', token + '"}'):
        frame = {"type": "response.function_call_arguments.delta", "item_id": "fc_1", "delta": piece}
        message = send_frame(kf, flow, json.dumps(frame), from_client=False)
        deltas.append(json.loads(message.text)["delta"])
    assert json.loads("".join(deltas)) == {"cmd": f"echo {PEM}"}


def test_a_detector_failure_logs_the_exception_type_and_not_its_text(guard, caplog, monkeypatch):
    kf = guard("redact")
    leaked = "leaked-" + "request-text"

    def boom(flow, host):
        raise ValueError(leaked)

    monkeypatch.setattr(kf, "_inspect", boom)
    flow = make_flow()
    with caplog.at_level("ERROR", logger="keyfence"):
        kf.request(flow)
    assert flow.response.status_code == 403
    assert "ValueError" in caplog.text
    assert leaked not in caplog.text


def _compressed(encoding: str, body: bytes) -> bytes:
    if encoding == "gzip":
        return gzip.compress(body)
    if encoding == "deflate":
        return zlib.compress(body)
    if encoding == "br":
        pytest.importorskip("brotli")
        import brotli
        return brotli.compress(body)
    if encoding == "zstd":
        pytest.importorskip("zstandard")
        import zstandard
        return zstandard.ZstdCompressor().compress(body)
    raise AssertionError(encoding)


@pytest.mark.parametrize("encoding", ["x-gzip", "gzip, gzip"])
@pytest.mark.parametrize("mode", ["redact", "placeholder", "block"])
def test_a_body_that_cannot_be_decoded_is_refused_rather_than_sent_unscanned(guard, encoding, mode):
    kf = guard(mode)
    flow = make_flow(body=gzip.compress(BODY))
    flow.request.headers["content-encoding"] = encoding
    kf.request(flow)
    assert flow.response is not None, f"{encoding} in {mode} forwarded the raw key"
    assert flow.response.status_code == 403


def test_a_body_that_cannot_be_decoded_is_only_reported_in_audit_mode(guard, caplog):
    kf = guard("audit")
    flow = make_flow(body=gzip.compress(BODY))
    flow.request.headers["content-encoding"] = "x-gzip"
    kf.request(flow)
    assert flow.response is None
    assert flow.request.raw_content == gzip.compress(BODY)
    assert "cannot be decoded" in caplog.text


def test_an_empty_body_with_an_undecodable_encoding_is_not_refused(guard):
    kf = guard("redact")
    flow = make_flow(body=b"")
    flow.request.headers["content-encoding"] = "x-gzip"
    kf.request(flow)
    assert flow.response is None


@pytest.mark.parametrize("encoding", ["gzip", "deflate", "br", "zstd"])
def test_a_decodable_compressed_body_is_still_redacted(guard, encoding):
    kf = guard("redact")
    flow = make_flow(body=_compressed(encoding, BODY))
    flow.request.headers["content-encoding"] = encoding
    kf.request(flow)
    assert flow.response is None, f"{encoding} was refused though it decodes"
    assert flow.request.headers["content-encoding"] == encoding
    assert flow.request.headers["content-length"] == str(len(flow.request.raw_content))
    text = flow.request.get_text(strict=True)
    assert KEY not in text
    json.loads(text)
def test_running_turns_stream_large_bodies_off(guard, caplog):
    from mitmproxy.test import taddons

    kf = guard("redact")
    with taddons.context(kf) as tctx:
        tctx.options.add_option("stream_large_bodies", Optional[str], None, "doc")
        tctx.options.stream_large_bodies = "1k"
        with caplog.at_level("WARNING", logger="keyfence"):
            kf.running()
        assert tctx.options.stream_large_bodies is None
        assert "stream_large_bodies was 1k" in caplog.text
        caplog.clear()
        kf.running()
        assert tctx.options.stream_large_bodies is None
        assert "stream_large_bodies was" not in caplog.text


SEPARATED_VAULT_SECRETS = {
    "double quote": "aB3" + '"xK9qLmN2',
    "backslash": "aB3" + "\\xK9qLmN2",
    "punctuation": "Pa" + ";ss,w0rd(x)9",
    "space": "correct" + " horse battery",
    "tab": "correct" + "\thorse\tbattery",
    "quoted": '"aB3 xK9' + 'qLmN2"',
}


@pytest.mark.parametrize("secret", SEPARATED_VAULT_SECRETS.values(), ids=SEPARATED_VAULT_SECRETS)
def test_redact_cuts_a_vault_secret_that_holds_separators_out_of_a_json_body(guard, secret):
    Vault().add(secret)
    kf = guard("redact", "notice: false\n")
    for template in ["my password is {S} ok", "mysql -u root -p{S} db", "user,{S},host", "{S}", "the value '{S}' is set"]:
        flow = make_flow(body=json.dumps({"messages": [{"role": "user", "content": template.format(S=secret)}]}).encode())
        kf.request(flow)
        sent = flow.request.get_text()
        assert json.loads(sent)["messages"][0]["content"] == template.format(S="[REDACTED:vault]"), template
        assert all(part not in sent for part in re.findall(r"[A-Za-z0-9]{3,}", secret))
        assert flow.response is None and kf.stats["errors"] == 0
    assert kf.stats["findings"] == 5


def test_placeholder_restores_a_vault_secret_that_holds_a_quote_a_backslash_and_a_space(guard):
    secret = "aB3" + '"xK9\\qLmN2 end'
    Vault().add(secret)
    kf = guard("placeholder")
    flow = make_flow(body=json.dumps({"content": f"my password is {secret} ok"}).encode())
    kf.request(flow)
    token = next(iter(flow.metadata[MAPPING_KEY]))
    assert json.loads(flow.request.get_text())["content"] == f"my password is {token} ok"
    flow.response = tutils.tresp(headers=http.Headers([(b"content-type", b"application/json")]),
                                 content=json.dumps({"text": f"use {token} now"}).encode())
    kf.response(flow)
    assert json.loads(flow.response.get_text())["text"] == f"use {secret} now"


def test_a_websocket_frame_with_a_vault_secret_that_holds_a_space_is_redacted(guard):
    secret = "correct" + " horse battery"
    Vault().add(secret)
    kf = guard("redact")
    message = send_frame(kf, make_ws_flow(), json.dumps({"text": f"my password is {secret} ok"}))
    assert not message.dropped
    assert json.loads(message.text)["text"] == "my password is [REDACTED:vault] ok"


def test_a_canary_that_holds_a_space_trips_in_running_text(guard, home, caplog):
    canary = "canary" + " value 0123456789"
    Vault().add_canary(canary, "/work/.env")
    kf = guard("redact")
    flow = make_flow(body=f"the tool printed {canary} again".encode())
    with caplog.at_level("WARNING", logger="keyfence"):
        kf.request(flow)
    assert "CANARY tripped" in caplog.text and "/work/.env" in caplog.text
    assert flow.request.get_text() == "the tool printed [REDACTED:canary] again"


def test_an_exec_environment_secret_that_holds_a_space_is_redacted_in_running_text(guard, home, monkeypatch):
    from keyfence.runner import build_env_vault
    phrase = "correct" + " horse battery"
    env_vault = build_env_vault({"APP_PASSPHRASE": phrase, "HOME": "/x"})
    monkeypatch.setenv(ENV_VAULT_VAR, str(env_vault.path))
    kf = guard("redact")
    assert kf.vault.shapes == [(7, 21, 7)]
    Vault().add("added-during" + "-the-session-1")
    os.utime(home / "vault.json", (1, 1))
    flow = make_flow(body=f"the phrase {phrase} was printed\nAPP_PASSPHRASE={phrase}\nTERM=xterm".encode())
    kf.request(flow)
    assert flow.request.get_text() == "the phrase [REDACTED:vault] was printed\nAPP_PASSPHRASE=[REDACTED:vault]\nTERM=xterm"


def test_a_secret_that_spans_the_quotes_of_the_json_itself_is_refused_not_sent(guard):
    secret = '{"user": "admin", "pass' + 'word": "hunter2 secret"}'
    Vault().add(secret)
    kf = guard("redact")
    flow = make_flow(body=('{"input": ' + secret + "}").encode())
    kf.request(flow)
    assert flow.response is not None and flow.response.status_code == 403
    inside = make_flow(body=json.dumps({"content": f"cat creds.json\n{secret}\n"}).encode())
    kf.request(inside)
    assert inside.response is None
    assert json.loads(inside.request.get_text())["content"] == "cat creds.json\n[REDACTED:vault]\n"
