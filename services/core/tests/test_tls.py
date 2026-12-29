"""The channel to the desktop: only TLS 1.3, only with the key of the box."""

from __future__ import annotations

import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from home_network import running
from owner import new_key, pair_body

from bastion_core import serve
from bastion_core.app import create_app
from bastion_core.crypto import response_signing_message
from bastion_core.identity import BoxIdentity
from bastion_core.serve import publish_certificate
from bastion_core.tls import CERT_NAME


def live_app(db: Path | str = ":memory:"):
    return create_app(db_path=db, mode="live", agent_secret="tls-test-secret")


@pytest.fixture(scope="module")
def box(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[int, Path]]:
    """A real box on a free port: where it listens, and its public certificate."""
    db = tmp_path_factory.mktemp("box") / "core.db"
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("BASTION_PAIRING_CODE", "BSTN-4829-K7Q2")
        app = live_app(db)
    identity = app.state.engine.identity
    with running(app, identity) as port:
        yield port, publish_certificate(identity, str(db))


def handshake(port: int, context: ssl.SSLContext) -> ssl.SSLSocket:
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    return context.wrap_socket(raw, server_hostname=CERT_NAME)


def client_of(certificate: Path) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=str(certificate))


def test_the_certificate_holds_the_key_the_box_is_known_by(box) -> None:
    port, certificate = box
    with handshake(port, client_of(certificate)) as conn:
        assert conn.version() == "TLSv1.3"
        shown = x509.load_der_x509_certificate(conn.getpeercert(binary_form=True))
    raw = shown.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    with httpx.Client(verify=client_of(certificate)) as client:
        said = client.get(
            f"https://127.0.0.1:{port}/api/identity", extensions={"sni_hostname": CERT_NAME}
        )

    assert said.json()["public_key"] == f"ed25519:{raw.hex()}"


def test_pairing_and_the_kit_travel_over_tls(box) -> None:
    port, certificate = box
    _, public = new_key()
    with httpx.Client(
        base_url=f"https://127.0.0.1:{port}", verify=client_of(certificate), timeout=30
    ) as client:
        client.event_hooks["request"] = [
            lambda request: request.extensions.update(sni_hostname=CERT_NAME)
        ]
        paired = client.post("/api/wizard/pair", json=pair_body(client, public)).json()
        kit = client.post(
            "/api/emergency-kit/pdf", json={"recovery_key": paired["recovery_key"]}
        )

    assert kit.content.startswith(b"%PDF")


def test_older_tls_is_refused(box) -> None:
    port, certificate = box
    context = client_of(certificate)
    context.maximum_version = ssl.TLSVersion.TLSv1_2

    with pytest.raises((ssl.SSLError, ConnectionError)):
        handshake(port, context)


def test_the_port_says_nothing_in_the_clear(box) -> None:
    port, _ = box
    with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
        conn.sendall(b"GET /api/state HTTP/1.1\r\nHost: bastion\r\n\r\n")
        try:
            answer = conn.recv(4096)
        except ConnectionError:
            answer = b""

    assert b"HTTP" not in answer
    assert b"box_name" not in answer


@pytest.mark.parametrize(
    "said",
    [
        b"",
        b"GET /api/health HTTP/1.1\r\nHost: bastion\r\nX: ",
        b"POST /api/ai/chat HTTP/1.1\r\nHost: bastion\r\nContent-Length: 9\r\n\r\n{",
        b"GET /api/health HTTP/1.1\r\nHost: bastion\r\n\r\nG",
    ],
    ids=["nothing", "half the headers", "half the body", "half of the next request"],
)
def test_whoever_stops_half_way_loses_the_connection(
    box, monkeypatch: pytest.MonkeyPatch, said: bytes
) -> None:
    """They used to stay until the core was restarted, and there is only room for so many."""
    monkeypatch.setattr(serve, "PATIENCE_SECONDS", 0.2)
    port, certificate = box
    with handshake(port, client_of(certificate)) as conn:
        conn.sendall(said)
        conn.settimeout(3)  # less than the pause uvicorn allows after an answer
        try:
            while conn.recv(4096):
                pass
        except TimeoutError:
            pytest.fail("the connection is still open")
        except OSError:
            pass  # cut short, which is as good


def test_a_connection_that_gets_on_with_it_is_kept() -> None:
    class Transport:
        aborted = False

        def abort(self) -> None:
            self.aborted = True

    class Loop:
        def call_later(self, _seconds: float, _look) -> None:
            pass

    connection = serve.Impatient.__new__(serve.Impatient)
    connection.transport, connection.loop = Transport(), Loop()
    connection._last_seen = None
    for request in ("first", "second"):
        connection.cycle = request
        connection._still_there()
        assert connection.transport.aborted is False

    connection._still_there()  # nothing new since the last look
    assert connection.transport.aborted is True


def test_a_session_cannot_be_resumed(box) -> None:
    port, certificate = box
    context = client_of(certificate)
    with handshake(port, context) as conn:
        conn.sendall(b"GET /api/health HTTP/1.1\r\nHost: bastion\r\nConnection: close\r\n\r\n")
        while conn.recv(4096):
            pass
        assert not conn.session.has_ticket


def test_the_certificate_is_the_same_after_a_restart(tmp_path: Path) -> None:
    db = str(tmp_path / "core.db")
    first = BoxIdentity.beside(db)
    again = BoxIdentity.beside(db)

    assert first.certificate() == again.certificate()
    assert first.certificate() != BoxIdentity.beside(":memory:").certificate()


def test_the_key_is_not_left_in_the_temporary_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    seen: list[int] = []
    load = ssl.SSLContext.load_cert_chain

    def spy(self, path, *args):
        seen.append(os.stat(path).st_mode & 0o777)
        return load(self, path, *args)

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", spy)
    BoxIdentity.beside(":memory:").tls_context()

    assert len(seen) == 1
    if os.name == "posix":
        assert seen == [0o600]
    assert list(tmp_path.iterdir()) == []


def test_the_published_certificate_is_public_and_has_no_private_key(tmp_path: Path) -> None:
    db = str(tmp_path / "core.db")
    path = publish_certificate(BoxIdentity.beside(db), db)
    publish_certificate(BoxIdentity.beside(db), db)

    assert path.name == "box_tls.crt"
    assert b"PRIVATE" not in path.read_bytes()
    assert [p.name for p in tmp_path.glob("box_tls*")] == ["box_tls.crt"]


def test_no_answer_of_the_box_can_be_used_as_a_tls_signature() -> None:
    # The same key signs both. TLS signs 64 spaces and then its context (RFC 8446, 4.4.3), and a
    # certificate starts with a DER sequence, whatever a caller puts in the request.
    message = response_signing_message(
        method=" " * 64 + "TLS 1.3, server CertificateVerify\0",
        target="0",
        nonce="ab" * 16,
        request_sha256="",
        status=200,
        body=b"",
    )

    assert message.startswith(b"bastion-response-v1\n")


# --- how a box is started ---


def test_the_installed_service_serves_tls_only(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[3]
    unit = (root / "deploy/systemd/bastion-core.service").read_text(encoding="utf-8")
    start = next(line for line in unit.splitlines() if line.startswith("ExecStart="))
    command = start.split("/bin/python ")[1].split()
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    command[command.index("0.0.0.0")] = "127.0.0.1"
    command[command.index("8420")] = str(port)
    env = {
        **os.environ,
        "BASTION_MODE": "live",
        "BASTION_DB_PATH": str(tmp_path / "core.db"),
        "BASTION_AGENT_SECRET": "tls-test-secret",
    }

    core = subprocess.Popen([sys.executable, *command], env=env, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 20
        while True:
            try:
                with handshake(port, client_of(tmp_path / "box_tls.crt")) as conn:
                    assert conn.version() == "TLSv1.3"
                break
            except OSError:  # not up yet
                assert core.poll() is None and time.monotonic() < deadline
                time.sleep(0.1)
        with pytest.raises(httpx.HTTPError):
            httpx.get(f"http://127.0.0.1:{port}/api/health")
    finally:
        core.terminate()
        core.wait(10)


# --- a box started without TLS ---------------------------------------------------------------


@pytest.mark.parametrize(
    "address", ["192.168.1.50", "10.0.0.7", "testclient", "", "::ffff:192.168.1.50", "0.0.0.0"]
)
def test_a_real_box_refuses_the_clear_from_another_computer(address: str) -> None:
    app = live_app()
    client = TestClient(app, client=(address, 50_000))

    replies = [
        client.get("/api/state"),
        client.get("/api/metrics"),
        client.post("/api/emergency-kit/pdf", json={"recovery_key": "BSTN-TEST-ONLY"}),
        client.get("/api/state", headers={"x-forwarded-proto": "https"}),
        client.get("/api/state", headers={"host": "127.0.0.1", "x-forwarded-for": "127.0.0.1"}),
    ]

    assert [reply.status_code for reply in replies] == [403] * 5
    assert "TLS" in replies[0].json()["detail"]
    assert app.state.engine.store.list_queue() == []


@pytest.mark.parametrize("address", ["127.0.0.1", "::1"])
def test_the_box_itself_may_still_ask_in_the_clear(address: str) -> None:
    assert TestClient(live_app(), client=(address, 50_000)).get("/api/state").status_code == 200


def test_the_sandbox_needs_no_tls() -> None:
    app = create_app(mode="sandbox")

    assert TestClient(app, client=("192.168.1.50", 50_000)).get("/api/state").status_code == 200
