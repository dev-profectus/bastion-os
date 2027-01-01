"""GET /api/apps/{service}/logs: for a paired computer, and with nothing in it that is a secret."""

from __future__ import annotations

import base64
import json
import random
import string
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, get_args

import pytest
from fastapi.testclient import TestClient
from owner import logs_params, new_key
from test_queue_integrity import Box

from bastion_core.app import create_app
from bastion_core.app_logs import CUT_BY_AGENT, LINE_CHARS, MAX_LINES, REDACTED, TOTAL_CHARS, redact
from bastion_core.crypto import logs_signing_message
from bastion_core.models import ServiceId

AGENT = Path(__file__).resolve().parents[2] / "agent" / "src" / "bastion_agent" / "app_logs.py"
# Made up, and never whole in this file, so that no scanner takes them for real ones.
HEX = "".join(f"{n:02x}" for n in range(3, 35))
B64 = base64.b64encode(bytes(range(7, 55))).decode()
JWT = ".".join(
    base64.urlsafe_b64encode(part).decode().rstrip("=")
    for part in (b'{"alg":"HS256"}', b'{"sub":"1234567"}', bytes(range(32)))
)
PEM = [
    "-----BEGIN " + "PRIVATE KEY-----",
    B64[:30],
    B64[30:60],
    "aB3=",
    "-----END " + "PRIVATE KEY-----",
]

SECRETS = [
    ("password=hunter2", "hunter2"),
    ("DB_PASSWORD: 'correct horse battery'", "horse"),
    ('{"user":"x","pass":"hunter2","n":1}', "hunter2"),
    ("passwd hunter2", "hunter2"),
    ("--password hunter2 --verbose", "hunter2"),
    ("pass\x1b[1mword\x1b[0m=hunter2", "hunter2"),
    ("pass\u200bword=hunter2", "hunter2"),
    ("ｐａｓｓｗｏｒｄ＝hunter2", "hunter2"),
    ("a senha: hunter2", "hunter2"),
    ("palavra-passe hunter2", "hunter2"),
    ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
    ("auth is basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
    ("Bearer abc.def", "abc.def"),
    ("X-Auth-Token=abc", "abc"),
    ("accessToken%3Dabc", "abc"),
    ("Cookie: a=b; c=d", "c=d"),
    ("api key 1234", "1234"),
    ("2fa code: 123456", "123456"),
    ("key=short1", "short1"),
    (f"value {HEX}", HEX[:16]),
    (f"value {HEX.upper()}", HEX.upper()[:16]),
    (f"value {HEX[:32]}", HEX[:12]),
    (f"digest({B64})", B64[:12]),
    (f"got {JWT} ok", JWT[:12]),
    (f"got {JWT} ok", JWT[-12:]),
    ("AKIA" + "IOSFODNN7" + "EXAMPLE", "IOSFODNN7"),
    ("MyLongAppPassword1 hunter2", "hunter2"),
    ("id q3Jk/8sLw0PzA+xT1y2Zug==", "8sLw0PzA"),
    ("mail to ana.silva@example.org now", "silva"),
    ("mail to <ana@example.org>", "ana@"),
    ("GET /u/ana%40example.org", "ana"),
    ("https://ana:p,ss@example.org/x", "p,ss"),
    ("GET /login?name=ana&x=1 HTTP/1.1", "ana"),
    ("Username: ana", "ana"),
    ('{"userName":"ana"}', "ana"),
    ("from 192.168.1.20:5000", "192.168"),
    ("from 203.0.113.9", "203.0"),
    ("host-192-168-1-20.lan", "192-168"),
    ("from [2001:db8::7]:443", "db8"),
    ("from:2001:db8:1:2:3:4:5:6", "db8"),
    ("from fe80::1%eth0", "fe80"),
    ("from ::ffff:192.168.1.20", "ffff"),
    ("mac 02:00:5e:10:20:30", "5e"),
    ("mac 02-00-5e-10-20-30", "5e"),
    # Whoever has one of these addresses is let in. They have no digit here, as one in twelve has.
    ('"GET /s/pGkaLwqxYzQbabc HTTP/1.1" 200', "pGkaLwqx"),
    ('"GET /index.php/s/pGkaLwqxYzQbabc/download HTTP/1.1" 200', "pGkaLwqx"),
    ("GET /public.php/dav/files/pGkaLwqxYzQbabc/x.jpg", "pGkaLwqx"),
    ("GET /apps/files_sharing/publicpreview/pGkaLwqxYzQbabc", "pGkaLwqx"),
    ("GET /call/kwxyzabc", "kwxyzabc"),
    ("GET /api/push/AbCdEfGhIj", "AbCdEf"),
    ("GET /api/sends/access/AbCdEfGhIj", "AbCdEf"),
    ('{"username":"a\\"da silva","n":1}', "silva"),
    ('{"said":"{\\"user\\":\\"Ana Silva\\",\\"n\\":1}"}', "silva"),
    ("pw=hunter2", "hunter2"),
    ("db_pw: hunter2", "hunter2"),
    ("wifi psk hunter2", "hunter2"),
    ("a passe: hunter2", "hunter2"),
    ("contraseña: hunter2", "hunter2"),
    ("Passwort: hunter2", "hunter2"),
    ("seed phrase: apple banana cherry", "banana"),
    ("mnemonic apple banana cherry", "apple"),
    ("recovery code: 1234-5678", "5678"),
    ("backup codes 1234 5678", "5678"),
    ("auth=abc123", "abc123"),
    ("csrf=abc12", "abc12"),
    ("sid=abc12", "abc12"),
    ("MYSQL_USER=ana", "ana"),
    ("value JBSWYDPEHPKPXPAB", "JBSWY"),
    ("admin:$2y$10$abcdefgh.ijklmno.pqrstuv.wxyz", "ijklmno"),
    ("got $argon2id$v=19$m=65540,t=3,p=4$c29tZQ$aGFzaA", "c29tZQ"),
    ("call +351 910 000 000 now", "910"),
]


@pytest.mark.parametrize("line, secret", SECRETS)
def test_no_secret_is_left_in_a_line(line: str, secret: str) -> None:
    for before in ("", "2027-01-02 10:20:30 [info] ", "x" * 300 + " "):
        [clean] = redact([f"{before}{line}"])
        assert secret.lower() not in clean.lower()
        assert REDACTED in clean
        assert redact([clean]) == [clean] or secret.lower() not in redact([clean])[0].lower()


@pytest.mark.parametrize(
    "line",
    [
        "2027-01-02T10:20:30.123Z INFO Server started on port 8384",
        "[2027-01-02 10:20:30.123][vaultwarden::api::identity][ERROR] Something failed",
        "std::bad_alloc in the parser",
        '"GET /status.php HTTP/1.1" 200 1234',
        "syncthing v2.2.0 (go1.25 linux-amd64) started",
        "PHP Warning: Undefined variable in /var/www/html/lib/base.php on line 42",
        "Ready in 12:30:45",
        '[02/Jan/2027:10:20:30 +0000] "GET / HTTP/1.1" 200 1234 5678',
        "Passed 12 checks, the seeds of the monkey are ready",
        "",
    ],
)
def test_an_ordinary_line_stays_readable(line: str) -> None:
    assert redact([line]) == [line]


def test_a_key_over_many_lines_goes_whole() -> None:
    around = ["before", *PEM, "after"]
    assert redact(around) == ["before", REDACTED, "after"]
    # Its start is older than these lines, or its end is not written yet.
    assert redact(around[3:]) == [REDACTED, "after"]
    assert redact(around[:4]) == ["before", REDACTED]
    [one] = redact(["loaded " + "\\n".join(PEM) + " fine"])
    assert one == f"loaded {REDACTED} fine"


@pytest.mark.parametrize("asked", ["-----BEGIN", "--- BEGIN x ---", PEM[0]])
def test_a_request_cannot_hide_the_others(asked: str) -> None:
    """An app writes down the address that anyone on the network asked for."""
    line = f'"GET /{asked} HTTP/1.1" 404'
    other = '"GET /status.php HTTP/1.1" 200'
    clean = redact([other, line, other, line, other])
    assert [clean[0], clean[2], clean[4]] == [other] * 3
    end = line.replace("BEGIN", "END")
    assert redact([other, line, other, end, other])[::2] == [other] * 3
    assert redact([other, other, end, other])[:2] == [other] * 2


def test_a_key_with_its_headers() -> None:
    headers = ["Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-256-CBC,00", ""]
    assert redact(["a", PEM[0], *headers, *PEM[1:], "b c"]) == ["a", REDACTED, "b c"]
    assert redact([*headers, *PEM[1:], "b c"]) == [REDACTED, "b c"]


def test_a_secret_on_the_line_after_its_name() -> None:
    assert redact(["Your password:", "", "hunter2", "next"]) == [
        "Your password [redacted]",
        "",
        REDACTED,
        "next",
    ]


def test_a_list_of_secrets_goes_whole() -> None:
    for start in ("- ", "  admin: ", "1. ", "* "):
        lines = ["New passwords:", f"{start}hunter2", f"{start}hunter3", f"{start}hunter4", "Ready"]
        clean = redact(lines)
        assert "hunter" not in "".join(clean)
        assert clean[-1] == "Ready"
    assert redact(["Your new password", "hunter2", "Ready"])[1:] == [REDACTED, "Ready"]


def test_a_secret_whose_name_is_older_than_these_lines(box: tuple[Box, Path]) -> None:
    """Every line is once the oldest one: then nobody can see what the one before it said."""
    made, logs = box
    lists = ["hunter2"], ["", "hunter2"], ["- hunter2", "- hunter3"]
    for lines in ([*lines, "Ready"] for lines in lists):
        _write(logs, vaultwarden={"lines": lines, "cut": True})
        said = _read(made)
        assert "hunter" not in said.text
        assert said.json()["lines"][-1] == "Ready"
    _write(logs, vaultwarden={"lines": ["hunter2"] + ["Ready"] * MAX_LINES, "cut": False})
    assert _read(made).json()["lines"][0] == REDACTED  # the core cut it here
    _write(logs, vaultwarden={"lines": ["Starting", "Ready"], "cut": False})
    assert _read(made).json()["lines"] == ["Starting", "Ready"]


@pytest.mark.parametrize("length", range(4080, 4130, 7))
def test_half_a_secret_that_the_agent_cut(length: int) -> None:
    """The agent cuts long lines: what is left of a key may be too short to look like one."""
    line = ("x" * 50 + " ") * 80
    line = (line[: length - 10] + " " + HEX)[:4096]
    [clean] = redact([line])
    assert HEX[:4] not in clean


def test_random_keys_of_many_kinds() -> None:
    pick = random.Random(1130)  # nosec B311
    kinds = {
        "hex": (string.hexdigits[:16], 32),
        "base62": (string.ascii_letters + string.digits, 32),
        "base64": (string.ascii_letters + string.digits + "+/", 64),
        "url": (string.ascii_letters + string.digits + "-_", 43),
    }
    for letters, length in kinds.values():
        for _ in range(500):
            key = "".join(pick.choices(letters, k=length))
            [clean] = redact([f"2027-01-02 started with {key}, ok"])
            longest = max((len(part) for part in clean.split() if part in key), default=0)
            assert key not in clean and key[:12] not in clean and key[-12:] not in clean, clean
            assert longest < 12


def test_hostile_text_does_not_hold_the_box() -> None:
    shapes = ["-", "a", "1.", ":", "a:", "@", "a@", " ", "\x1b]", "\x1b[", "?", "=", "aA", "\ufdfa"]
    shapes += ["basic ", "user ", "user: '", "--- END", "--- BEGIN", "pwd", "1-"]
    for shape in shapes:
        line = (shape * 4096)[:4095]
        start = time.perf_counter()
        redact([line] * 16)
        assert time.perf_counter() - start < 2, shape


def test_text_that_grows_when_it_is_cleaned_is_cut_again() -> None:
    """One letter may become 18, and every rule would then run over a megabyte."""
    [clean] = redact(["\ufdfa" * 4000])
    assert len(clean) <= CUT_BY_AGENT + len(REDACTED) + 1
    [clean] = redact(["\ufdfa " * 215 + HEX + " " + "\ufdfa" * 100])
    assert not [n for n in range(len(HEX) - 5) if HEX[n : n + 6] in clean]


NONCE = "0123456789abcdef" * 2
HEADERS = {"X-Bastion-Nonce": NONCE}


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Box, Path]:
    logs = tmp_path / "logs.json"
    monkeypatch.setenv("BASTION_LOGS_PATH", str(logs))
    return Box(tmp_path / "live.db"), logs


def _write(logs: Path, **apps: Any) -> None:
    said = {"collected_at": datetime.now(UTC).isoformat(), "apps": apps}
    logs.write_text(json.dumps(said), encoding="utf-8")


def _read(made: Box, service: str = "vaultwarden", **over: Any) -> Any:
    params = logs_params(made.client, made.key, made.public, service, NONCE) | over
    return made.client.get(f"/api/apps/{service}/logs", params=params, headers=HEADERS)


def test_everything_together(box: tuple[Box, Path]) -> None:
    made, logs = box
    lines = [line for line, _ in SECRETS] + ["Ready", *PEM]
    _write(logs, vaultwarden={"lines": lines, "cut": False})
    reply = _read(made)

    assert reply.status_code == 200
    assert reply.headers["cache-control"] == "no-store"
    assert reply.headers["x-content-type-options"] == "nosniff"
    said = reply.json()
    assert set(said) == {"service", "status", "collected_at", "truncated", "lines"}
    assert (said["service"], said["status"], said["truncated"]) == ("vaultwarden", "ok", False)
    assert "Ready" in said["lines"]
    text = reply.text.lower()
    assert [secret for _, secret in SECRETS if len(secret) > 3 and secret.lower() in text] == []
    assert [part for part in PEM if part.lower() in text] == []


def test_there_is_never_too_much(box: tuple[Box, Path]) -> None:
    made, logs = box
    _write(logs, vaultwarden={"lines": ["word " * 800] * 1000 + ["last"], "cut": False})
    said = _read(made).json()
    assert said["truncated"] and said["lines"][-1] == "last"
    assert len(said["lines"]) <= MAX_LINES
    assert max(map(len, said["lines"])) == LINE_CHARS + 1
    assert sum(len(line) + 1 for line in said["lines"]) <= TOTAL_CHARS
    _write(logs, vaultwarden={"lines": ["one"], "cut": True})
    assert _read(made).json()["truncated"]


@pytest.mark.parametrize(
    "service",
    ["portainer", "VAULTWARDEN", "vaultwarden ", "bastion-vaultwarden", "%2e%2e%2fetc", "a;id"],
)
@pytest.mark.parametrize("mode", ["live", "sandbox"])
def test_any_other_service_is_refused(tmp_path: Path, service: str, mode: str) -> None:
    client = TestClient(
        create_app(db_path=tmp_path / "x.db", mode=mode, agent_secret="x"),
        base_url="https://testserver",
    )
    reply = client.get(f"/api/apps/{service}/logs")
    assert reply.status_code == 404
    assert reply.headers["cache-control"] == "no-store"
    assert service not in reply.text


def test_only_a_paired_computer_reads_them(box: tuple[Box, Path]) -> None:
    """And trying does not fill the audit log."""
    made, logs = box
    _write(logs, vaultwarden={"lines": ["family.kdbx opened"], "cut": False})
    audited = made.client.get("/api/audit").json()["count"]
    stranger, public = new_key()
    for_another = logs_params(made.client, made.key, made.public, "adguard", NONCE)
    refused = [
        {"device_public_key": None, "signature": None},
        {"signature": None},
        {"signature": "00" * 64},
        {"signature": "not hex"},
        for_another,
        logs_params(made.client, stranger, public, "vaultwarden", NONCE),
        logs_params(made.client, made.key, made.public, "vaultwarden", "f" * 32),
    ]
    for over in refused:
        reply = _read(made, **over)
        assert reply.status_code == 403
        assert "family" not in reply.text
        assert reply.headers["cache-control"] == "no-store"
    assert made.client.get("/api/audit").json()["count"] == audited
    # The address, as the log of the server keeps it, is not enough to ask again.
    address = _read(made).request.url
    for headers in ({}, {"X-Bastion-Nonce": ""}, {"X-Bastion-Nonce": "f" * 32}):
        assert made.client.get(str(address), headers=headers).status_code == 403
    assert _read(made).status_code == 200
    made.app.state.engine.paired_devices.clear()
    assert _read(made).status_code == 403


def test_what_the_box_does_not_have_is_said_clearly(box: tuple[Box, Path]) -> None:
    made, logs = box

    def status(service: str = "vaultwarden") -> str:
        reply = _read(made, service)
        assert reply.status_code == 200
        return reply.json()["status"]

    assert status() == "unavailable"  # an agent of 1.12.0 writes none
    _write(logs, vaultwarden=None, adguard={"lines": [], "cut": False})
    assert [status(), status("adguard"), status("syncthing")] == ["unavailable", "empty", "off"]


@pytest.mark.parametrize(
    "text",
    ["", "[]", "{", "[" * 9_000, '{"apps": []}', '{"apps": {}}', '{"apps": {}, "collected_at": 5}']
    + [
        json.dumps({"collected_at": "2027-01-02T00:00:00Z", "apps": {"vaultwarden": odd}})
        for odd in ([], "x", 5, {}, {"lines": "abc"}, {"lines": [1]}, {"lines": {"a": "b"}})
    ],
)
def test_a_file_that_makes_no_sense_is_no_lines(box: tuple[Box, Path], text: str) -> None:
    made, logs = box
    logs.write_text(text, encoding="utf-8")
    reply = _read(made)
    assert (reply.status_code, reply.json()["lines"]) == (200, [])
    assert reply.json()["status"] in ("unavailable", "off")


def test_text_that_no_answer_can_carry(box: tuple[Box, Path]) -> None:
    made, logs = box
    _write(logs, vaultwarden={"lines": ["half \ud83d an emoji", "\x00\x07bell \u202eabc"]})
    assert _read(made).json()["lines"] == ["half  an emoji", "bell abc"]


def test_the_sandbox_has_none(tmp_path: Path) -> None:
    client = TestClient(create_app(mode="sandbox"))
    for service in get_args(ServiceId):
        said = client.get(f"/api/apps/{service}/logs").json()
        assert (said["status"], said["lines"]) == ("sandbox", [])


def test_the_agent_and_the_core_agree_on_where_a_line_was_cut() -> None:
    source = AGENT.read_text(encoding="utf-8")
    assert f"LINE_CHARS = {CUT_BY_AGENT}\n" in source
    assert f"LINES = {MAX_LINES}\n" in source


def test_asking_too_often_waits(box: tuple[Box, Path]) -> None:
    made, _ = box
    assert [_read(made).status_code for _ in range(31)] == [200] * 30 + [429]


def test_the_desktop_signs_the_same_words() -> None:
    vectors = AGENT.parents[4] / "apps" / "desktop" / "src" / "protocol-vectors.json"
    said = json.loads(vectors.read_text(encoding="utf-8"))["logs"]
    message = said.pop("message")
    assert logs_signing_message(**said).decode() == message
