"""Secrets, TOTP, redaction, scope and the profile file."""

from __future__ import annotations

import base64
import html
import json
import shlex
import subprocess
import sys
import time
import types
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, quote_plus

import pytest

from airaider.authn import scope, secret_refs, totp
from airaider.authn.client import Session
from airaider.authn.login import register_session
from airaider.authn.manager import _names_user
from airaider.authn.profile import ProfileError, load_profile
from airaider.authn.redaction import (
    Redactor,
    add_secret,
    clear_secrets,
    redact,
    redact_bytes,
    redact_data,
    redact_file_text,
)
from airaider.authn.secret_refs import SecretError, resolve
from airaider.authn.totp import TotpGenerator, decode_seed, hotp


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


SECRET = 'p@ss "w/ö\\rd+1&x'


@pytest.fixture(autouse=True)
def _no_secrets() -> Iterator[None]:
    clear_secrets()
    yield
    clear_secrets()


# --- TOTP -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("algorithm", "key", "time", "expected"),
    [
        ("SHA1", b"12345678901234567890", 59, "94287082"),
        ("SHA1", b"12345678901234567890", 1111111109, "07081804"),
        ("SHA1", b"12345678901234567890", 20000000000, "65353130"),
        ("SHA256", b"12345678901234567890123456789012", 59, "46119246"),
        ("SHA512", b"1234567890" * 6 + b"1234", 59, "90693936"),
    ],
)
def test_totp_rfc6238_vectors(algorithm: str, key: bytes, time: int, expected: str) -> None:
    assert hotp(key, time // 30, digits=8, algorithm=algorithm) == expected


def test_totp_waits_instead_of_repeating_a_code() -> None:
    now = [100.0]
    slept: list[float] = []

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    codes = TotpGenerator("jbsw y3dp ehpk 3pxp", clock=lambda: now[0], sleep=sleep)
    first, second = codes.next_code(), codes.next_code()
    assert first != second
    assert slept == [pytest.approx(20.05)]


def test_bad_totp_seed_is_not_quoted() -> None:
    with pytest.raises(ValueError, match="not valid base32") as error:
        decode_seed("not-base32-1!")
    assert "1!" not in str(error.value)


# --- redaction ------------------------------------------------------------


@pytest.mark.parametrize(
    "encode",
    [
        str,
        lambda s: quote(s, safe=""),
        quote,
        quote_plus,
        lambda s: quote(s, safe="").lower() if s.islower() else quote(s, safe="@/"),
        lambda s: "".join(f"%{b:02x}" for b in s.encode()),
        lambda s: json.dumps(s)[1:-1],
        lambda s: json.dumps(s, ensure_ascii=False)[1:-1],
        lambda s: json.dumps(json.dumps(s))[3:-3],
        html.escape,
        lambda s: base64.b64encode(s.encode()).decode(),
        lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("="),
        lambda s: base64.b64encode(b"u:" + s.encode()).decode(),
        lambda s: base64.b64encode(b"user:" + s.encode() + b"\n").decode(),
        lambda s: base64.b64encode(b"admin:" + s.encode() + b"!!").decode(),
        lambda s: s.encode().hex(),
        repr,
    ],
)
def test_redaction_finds_encoded_forms(encode: Any) -> None:
    redactor = Redactor()
    redactor.add(SECRET, "user_a password")
    encoded = encode(SECRET)
    masked = redactor.redact(f"before {encoded} after")
    assert "[REDACTED:user_a password]" in masked
    assert masked.startswith("before ")
    assert masked.endswith(" after")
    assert SECRET not in masked
    # At most the few base64 characters shared with the neighbours survive.
    assert len(masked) < len("before [REDACTED:user_a password] after") + 14


def test_redaction_of_codes_respects_longer_numbers() -> None:
    redactor = Redactor()
    redactor.add("123456", "code", code=True)
    assert redactor.redact("otp=123456&id=91234567") == "otp=[REDACTED:code]&id=91234567"


def test_redaction_masks_the_longest_secret_whole() -> None:
    redactor = Redactor()
    redactor.add("hunter22", "a")
    redactor.add("hunter22-extended", "b")
    assert redactor.redact("x hunter22-extended") == "x [REDACTED:b]"


def test_redaction_keeps_json_structure() -> None:
    redactor = Redactor()
    redactor.add("status", "password")
    text = json.dumps({"status": "completed", "note": "it is status"})
    assert json.loads(redactor.redact_json(text)) == {
        "status": "completed",
        "note": "it is [REDACTED:password]",
    }


def test_marker_never_contains_the_secret() -> None:
    redactor = Redactor()
    redactor.add("admin", "admin password")
    assert redactor.redact("login admin") == "login [REDACTED]"


# --- secret references ----------------------------------------------------


def test_env_reference(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("APP_PW", "value-1")
    assert resolve("env:APP_PW", base_dir=tmp_path) == "value-1"
    monkeypatch.delenv("APP_PW")
    with pytest.raises(SecretError, match="APP_PW is not set"):
        resolve("env:APP_PW", base_dir=tmp_path)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_file_reference_needs_private_permissions(tmp_path: Path) -> None:
    file = tmp_path / "pw"
    file.write_text("from-file\n", encoding="utf-8")
    file.chmod(0o640)
    with pytest.raises(SecretError, match="chmod 600"):
        resolve("file:pw", base_dir=tmp_path)
    file.chmod(0o600)
    assert resolve(f"file:{file}", base_dir=tmp_path) == "from-file"
    with pytest.raises(SecretError, match="not a regular file"):
        resolve(f"file:{tmp_path}", base_dir=tmp_path)


def test_keychain_reference(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def run(command: list[str], **_kwargs: Any) -> Any:
        calls.append(command)
        found = command[5] == "ai-raider.local.APP_PW"
        return subprocess.CompletedProcess(command, 0 if found else 44, "from-keychain\n", "")

    monkeypatch.setenv("USER", "tester")
    monkeypatch.setattr(secret_refs.subprocess, "run", run)
    monkeypatch.setattr(secret_refs.platform, "system", lambda: "Darwin")
    assert resolve("keychain:APP_PW", base_dir=tmp_path) == "from-keychain"
    assert calls[0][1:5] == ["find-generic-password", "-a", "tester", "-s"]
    with pytest.raises(SecretError, match="no item"):
        resolve("keychain:OTHER", base_dir=tmp_path)
    monkeypatch.setattr(secret_refs.platform, "system", lambda: "Linux")
    with pytest.raises(SecretError, match="only on macOS"):
        resolve("keychain:APP_PW", base_dir=tmp_path)


def test_short_secret_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("APP_PW", "abc")
    with pytest.raises(SecretError, match="shorter than 4"):
        resolve("env:APP_PW", base_dir=tmp_path)


# --- scope ----------------------------------------------------------------


def test_origins() -> None:
    assert scope.parse_origin("HTTPS://App.Example.com:443/x") == "https://app.example.com"
    assert scope.sandbox_side("http://127.0.0.1") == "http://host.docker.internal"
    assert scope.host_side("http://host.docker.internal:3000") == "http://localhost:3000"
    for bad in ("app.example.com", "ftp://x", "https://good.example@evil.example", "http://a\\b"):
        with pytest.raises(scope.ScopeError):
            scope.parse_origin(bad)
    targets = ["https://example.com"]
    assert scope.is_covered_by("https://api.example.com", targets)
    assert not scope.is_covered_by("https://notexample.com", targets)


def test_policy_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    # Without the package there is no policy.
    monkeypatch.setattr(scope, "_POLICY_PACKAGE", "airaider.no_such_package")
    assert scope.policy_allows("https://a.example/")
    with pytest.raises(scope.ScopeError, match="no engagement policies"):
        scope.activate_policy("x.yaml")
    # With it, its answer counts.
    package = types.ModuleType("airaider.fake_policy")
    package.is_url_allowed = lambda url: "allowed" in url  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "airaider.fake_policy", package)
    monkeypatch.setattr(scope, "_POLICY_PACKAGE", "airaider.fake_policy")
    assert scope.policy_allows("https://allowed.example/")
    assert not scope.policy_allows("https://other.example/")


def test_broken_policy_package_does_not_mean_no_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_name: str) -> Any:
        raise ModuleNotFoundError("No module named 'yaml2'", name="yaml2")

    monkeypatch.setattr(scope.importlib, "import_module", fail)
    with pytest.raises(ModuleNotFoundError):
        scope.policy_allows("https://a.example/")


# --- profile --------------------------------------------------------------

GOOD = """
version: 1
origin: https://app.example.com
check: {url: /me, text: Signed in}
identities:
  user_a:
    role: customer
    owns: [order 1001]
    auth: {method: form, login_url: /login, username: a@example.com, password: "env:APP_PW"}
"""


def _load(tmp_path: Path, text: str) -> Any:
    file = tmp_path / "auth.yaml"
    file.write_text(text, encoding="utf-8")
    file.chmod(0o600)
    return load_profile(file)


def test_profile_loads_and_registers_secrets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("APP_PW", "value-12345")
    profile = _load(tmp_path, GOOD)
    identity = profile.identities["user_a"]
    assert identity.check_url == "https://app.example.com/me"
    assert identity.max_login_attempts == 2
    assert "value-12345" not in repr(profile)
    assert redact("got value-12345") == "got [REDACTED:user_a password]"


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("role: customer", "role: customer\n    rolee: x", "rolee: Extra inputs"),
        ("version: 1", "version: 1\ntypo: 1", "typo: Extra inputs"),
        ("username: a@example.com", "username: a, pasword: x", "pasword: Extra inputs"),
        ("version: 1", "version: 2", "version"),
        ('"env:APP_PW"', "value-12345", "must be a reference"),
        ('"env:APP_PW"', '"plain:value-12345"', "allow_plaintext_secrets"),
        ("check: {url: /me, text: Signed in}", "", "has no check"),
        ("{url: /me,", "{url: 'https://evil.example/me',", "check.url is on https://evil"),
        ("login_url: /login", "login_url: '//evil.example/login'", "login_url is on"),
        ("user_a:", "'user a':", "identity names"),
        ("method: form", "method: magic", "method"),
        ("user_a:", "anonymous:", "belongs to the identity anonymous"),
        ("version: 1", "version: 1\nversion: 1", "duplicate key"),
        ("version: 1", "version: 1\nbad: [value-12345", "not valid YAML"),
    ],
)
def test_profile_errors_are_clear_and_quote_no_secret(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, old: str, new: str, message: str
) -> None:
    monkeypatch.setenv("APP_PW", "value-12345")
    assert old in GOOD
    with pytest.raises(ProfileError) as error:
        _load(tmp_path, GOOD.replace(old, new, 1))
    assert message in str(error.value)
    assert "value-12345" not in str(error.value)
    assert error.value.__cause__ is None


def test_plaintext_needs_opt_in_and_a_private_file(tmp_path: Path) -> None:
    text = GOOD.replace('"env:APP_PW"', '"plain:value-12345"') + "allow_plaintext_secrets: true\n"
    assert _load(tmp_path, text).identities["user_a"].secrets["password"] == "value-12345"
    (tmp_path / "auth.yaml").chmod(0o644)
    with pytest.raises(ProfileError, match="chmod 600"):
        load_profile(tmp_path / "auth.yaml")


def test_password_inside_an_identity_name_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("APP_PW", "user")
    with pytest.raises(ProfileError, match="rename the identity"):
        _load(tmp_path, GOOD)


def test_file_content_is_masked_or_refused() -> None:
    clear_secrets()
    add_secret("s3cret-value", "user_a session")
    text = "ключ=s3cret-value\n".encode()
    assert redact_bytes(text) == "ключ=[REDACTED:user_a session]\n".encode()
    # Bytes that are not UTF-8 stay as they are.
    assert redact_bytes(b"\xff s3cret-value") == b"\xff [REDACTED:user_a session]"
    assert redact_bytes(b"\xff\x00data") == b"\xff\x00data"
    # Masking would damage a binary file, and a patch would hide the secret in it.
    assert redact_bytes(b"\x00s3cret-value") is None
    assert redact_bytes("s3cret-value".encode("utf-16")) is None
    clear_secrets()


# --- forms found by the review ----------------------------------------------


@pytest.mark.parametrize(
    "write",
    [
        lambda text: quote(quote(text, safe=""), safe=""),
        lambda text: quote(quote(quote(text, safe=""), safe=""), safe=""),
        lambda text: html.escape(html.escape(text)),
        shlex.quote,
        lambda text: "'" + text.replace("'", "'\\''") + "'",
        str.lower,
        str.upper,
    ],
)
def test_redaction_finds_repeated_and_shell_escapes(write: Any) -> None:
    secret = "It's <Tr0ub4dor>&3 zebra"
    add_secret(secret, "user_a password")
    shown = redact(f"before {write(secret)} after")
    assert "zebra" not in shown.lower()
    assert "3" not in shown
    assert shown.startswith("before ")
    assert shown.endswith(" after")


def test_plain_words_are_not_looked_for_in_other_cases() -> None:
    add_secret("Zebra", "user_a password")
    add_secret("Administrator", "admin password")
    assert redact("a zebra and an administrator") == "a zebra and an administrator"


def test_redaction_of_numbers_and_keys_in_json() -> None:
    add_secret("8812345", "user_a password")
    add_secret("4711", "user_b password")
    add_secret("status", "admin password")
    add_secret("k3y_as_a_Secret_value", "user_a session")
    text = json.dumps(
        {"pin": 8812345, "line": 4711, "status": True, "k3y_as_a_Secret_value": 1, "n": 88123450}
    )
    data = json.loads(redact_file_text("run.json", text))
    assert data == {
        "pin": "[REDACTED:user_a password]",
        "line": 4711,
        "status": True,
        "[REDACTED:user_a session]": 1,
        "n": 88123450,
    }


def test_every_form_of_a_stored_session_is_masked(tmp_path: Path) -> None:
    signed = "s%3AaBcD1234efGH5678.s1gnatur3%2Bvalue"
    nested = json.dumps({"auth": {"access": "opaque-t0ken-9f8e7d6c5b"}, "at": "2026-01-01T10:00Z"})
    stored = json.dumps(
        {"persist": nested, "api": "https://app.example.com/v1/items", "n": ["r3fresh-aaaabbbbcc"]}
    )
    session = Session(
        cookies=[{"name": "sid", "value": signed}],
        storage=[{"origin": "x", "localStorage": [{"name": "app", "value": stored}]}],
    )
    identity: Any = types.SimpleNamespace(
        name="user_a", origin="https://app.example.com", login_origin="https://app.example.com"
    )
    register_session(identity, session)
    for secret in (
        signed, "s:aBcD1234efGH5678.s1gnatur3+value", "aBcD1234efGH5678",
        "opaque-t0ken-9f8e7d6c5b", "r3fresh-aaaabbbbcc",
    ):  # fmt: skip
        assert secret not in redact(f"value {secret} end"), secret
    harmless = "https://app.example.com/v1/items at 2026-01-01T10:00Z"
    assert redact(harmless) == harmless


# --- TOTP and time ----------------------------------------------------------


def _codes(start: float) -> tuple[TotpGenerator, list[float], list[float]]:
    now, slept = [start], []

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    return TotpGenerator("JBSWY3DPEHPK3PXP", clock=lambda: now[0], sleep=sleep), now, slept


def test_totp_after_the_clock_was_set_back() -> None:
    codes, now, slept = _codes(3600 * 100.0)
    codes.next_code()
    now[0] -= 3600
    codes.next_code()
    assert sum(slept) == 0
    # A step that was used before the change is still not used twice.
    now[0] += 3600
    codes.next_code()
    assert slept == [pytest.approx(30.05)]


def test_totp_leaves_time_to_send_the_code() -> None:
    codes, now, slept = _codes(118.0)
    assert codes.next_code() == hotp(decode_seed("JBSWY3DPEHPK3PXP"), 4)
    assert slept == [pytest.approx(2.05)]
    assert now[0] >= 120


def test_identities_with_one_seed_do_not_send_the_same_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PW", "password-1")
    monkeypatch.setenv("SEED", "JBSWY3DPEHPK3PXP")
    monkeypatch.setattr(totp, "_wait", lambda _seconds: None)
    auth = "{method: form, login_url: /l, username: %s, password: 'env:PW', "
    auth += "totp: {secret: 'env:SEED'}}"
    file = tmp_path / "shared.yaml"
    file.write_text(
        "version: 1\norigin: https://app.example.com\ncheck: {url: /me}\nidentities:\n"
        f"  one: {{role: r, auth: {auth % 'ann@x.example'}}}\n"
        f"  two: {{role: r, auth: {auth % 'eve@x.example'}}}\n",
        encoding="utf-8",
    )
    one, two = load_profile(file).identities.values()
    assert one.totp is not None
    assert two.totp is not None
    assert one.totp.next_code() != two.totp.next_code()


def test_user_name_from_a_reference_is_masked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PW", "password-1")
    monkeypatch.setenv("MAIL", "ann.secret@corp.example")
    monkeypatch.setenv("WORD", "admin")
    file = tmp_path / "names.yaml"
    file.write_text(
        "version: 1\norigin: https://app.example.com\ncheck: {url: /me}\nidentities:\n"
        "  one: {role: r, auth: {method: basic, username: 'env:MAIL', password: 'env:PW'}}\n"
        "  two: {role: r, auth: {method: basic, username: 'env:WORD', password: 'env:PW'}}\n",
        encoding="utf-8",
    )
    load_profile(file)
    assert redact("ann.secret@corp.example opened /admin") == (
        "[REDACTED:one user name] opened /admin"
    )


# --- what of a session is masked ----------------------------------------------


def _registered(cookies: list[dict[str, Any]], stored: dict[str, str] | None = None) -> None:
    items = [{"name": name, "value": value} for name, value in (stored or {}).items()]
    identity: Any = types.SimpleNamespace(
        name="user_a", origin="https://app1.example.com", login_origin="https://sso.example.com"
    )
    session = Session(cookies=cookies, storage=[{"origin": "x", "localStorage": items}])
    register_session(identity, session)


HARMLESS = (
    "2026-12-25", "2026-12-25T12:43:51", "12:43:51", "20261225", "25.12.2026", "1766666666",
    "Fri, 25 Dec 2026 12:43:51 GMT", "/orders/", "/orders/1001", "src/orders/views.py",
    "https://app1.example.com", "https://app1.example.com/orders/1001", "app1.example.com",
    "https://sso.example.com/login", "customer", "administrator", "dark-mode", "eu-west-1",
    "vuln-0001", "America/New_York",
)  # fmt: skip


@pytest.mark.parametrize("http_only", [False, True])
def test_harmless_values_of_a_session_stay_readable(http_only: bool) -> None:
    # With HttpOnly, a number or a numbered word may be a session, so these are masked.
    doubtful = ("1766666666", "eu-west-1", "vuln-0001") if http_only else ()
    values = [value for value in HARMLESS if value not in doubtful]
    _registered(
        [{"name": f"c{i}", "value": v, "httpOnly": http_only} for i, v in enumerate(values)]
        + [{"name": f"e{i}", "value": quote(v, safe="")} for i, v in enumerate(values)],
        {f"k{i}": value for i, value in enumerate(values)},
    )
    for value in values:
        assert redact(f"at {value} end") == f"at {value} end"
    record = {
        "start_time": "2026-12-25T12:43:51.123456+00:00", "file": "src/orders/views.py:20",
        "target": "https://app1.example.com/orders/2002", "id": "vuln-0001",
    }  # fmt: skip
    assert redact_data(record) == record


@pytest.mark.parametrize(
    ("name", "value", "http_only"),
    [
        ("sid", "abcdefgh1", False),
        ("app_session", "12345678", False),
        ("x", "short-0ne", True),
        ("x", "9f8e7d6c5b4a39281706", False),
        ("x", "kqjxzvbtplmwqqrsaa", False),
        ("x", "8273645546372819", False),
        ("remember_me", "three-plain-words", False),
        ("x", "aBcDeFgHiJkLmNoPqR", False),
        ("ticket", "q7zkp2mw9x", False),
        ("MYSAPSSO2", "q7zkp2mw9x", False),
        ("login", "q7zkp2mw9x", False),
        ("access", "q7zkp2mw9x", False),
        ("refresh", "maple-tiger-cloud", False),
        ("x", "q7ZkP2mW", False),
        ("id", "q7ZkP2mW9xT4", False),
    ],
)
def test_values_that_may_be_a_token_are_masked(name: str, value: str, http_only: bool) -> None:
    _registered([{"name": name, "value": value, "httpOnly": http_only}])
    assert value not in redact(f"a {value} b")
    clear_secrets()
    if not http_only:
        _registered([], {name: value})
        assert value not in redact(f"a {value} b")


def test_token_inside_a_harmless_looking_value_is_masked() -> None:
    token = "abcDEF123456789xyz"
    for value in (
        f"https://app1.example.com/cb?token={token}&page=2",
        f"/reset/{token}",
        f'a:1:{{s:10:"session_id";s:18:"{token}";}}',
        json.dumps({"role": "customer", "nested": {"access": token}}),
    ):
        clear_secrets()
        _registered([{"name": "state", "value": value}])
        assert token not in redact(f"Bearer {token}"), value
        assert redact("role customer on page 2") == "role customer on page 2"
    clear_secrets()
    _registered([], {"app": json.dumps({"refresh_token": "tok-sh0rt"})})
    assert "tok-sh0rt" not in redact("x tok-sh0rt")
    # The outer name counts for everything inside it.
    clear_secrets()
    _registered([], {"auth": json.dumps({"a": {"value": "tok-sh0rt"}, "role": "customer"})})
    assert "tok-sh0rt" not in redact("x tok-sh0rt")


def test_times_of_the_program_survive_a_code_that_looks_like_a_part_of_them() -> None:
    add_secret("123456", "user_a one-time code", code=True)
    times = {"from": "2026-12-25T12:43:51.123456+00:00", "at": "2026-12-25 12:43:51 UTC"}
    assert redact_data(times) == times
    assert redact_data({"note": "code 123456"}) == {"note": "code [REDACTED:user_a one-time code]"}


@pytest.mark.parametrize(
    "run", ["\\", "%25", "&amp;", "a", "aA", "a-", "=", "a=", "/a", "a.", "[", "12:"]
)
def test_long_runs_are_masked_in_linear_time(run: str) -> None:
    """The target chooses these texts, and must not stop the scan with one."""
    add_secret("!Secret2024x", "user_a password")
    add_secret("Secret2024x&", "user_a other")
    text = run * (40_000 // len(run))
    started = time.process_time()
    assert "Secret2024x" not in redact(f"{text}!Secret2024x")
    redact(f"{text}Secret2024x{text}")
    # Longer than any cookie that a browser accepts.
    _registered([{"name": "x", "value": text[:5000]}, {"name": "sid", "value": f"{text[:5000]}!"}])
    assert time.process_time() - started < 4


@pytest.mark.parametrize(
    ("page", "user", "found"),
    [
        ('{"email":"alice\\u002Btest@example.com"}', "alice+test@example.com", True),
        ('{"name":"Jos\\u00e9"}', "José", True),
        ('{"u":"CORP\\\\alice"}', "CORP\\alice", True),
        ('{"url":"a\\/alice"}', "alice", True),
        ('<script>me={"m":"al\\u0040x.org"}</script>', "al@x.org", True),
        ('{"icon":"\\ud83d\\ude00", "u":"alice"}', "alice", True),
        ("<b>alice&#64;x.org</b>", "alice@x.org", True),
        ('{"email":"malice\\u002Btest@example.com"}', "alice+test@example.com", False),
        ('{"email":"alice\\u002Btest@example.com"}', "alice", False),
    ],
)
def test_check_user_reads_escaped_names(page: str, user: str, found: bool) -> None:
    assert _names_user(page, user) is found
