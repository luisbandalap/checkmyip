from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
from pathlib import Path
import socket

import paramiko
import pytest


@pytest.fixture(scope="module")
def checkmyip_module(tmp_path_factory):
    source = Path(__file__).resolve().parents[1] / "checkmyip.py"
    working_directory = tmp_path_factory.mktemp("checkmyip-import")
    previous_directory = os.getcwd()
    os.chdir(working_directory)
    try:
        spec = importlib.util.spec_from_file_location("checkmyip_under_test", source)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        os.chdir(previous_directory)


@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        ("192.0.2.1", "ipv4"),
        ("2001:db8::1", "ipv6"),
        ("192.0.2.256", "undefined"),
        ("not-an-ip", "undefined"),
    ],
)
def test_get_ip_family(checkmyip_module, ip, expected):
    assert checkmyip_module.get_ip_family(ip) == expected


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        (("::ffff:192.0.2.1", 1234), ("192.0.2.1", 1234)),
        (("2001:db8::1", 1234), ("2001:db8::1", 1234)),
    ],
)
def test_clean_ip(address, expected, checkmyip_module):
    assert checkmyip_module.clean_ip(address) == expected


def test_j2format_converts_newlines_to_crlf(checkmyip_module):
    assert checkmyip_module.j2format("Hello\n{{ name }}", {"name": "world"}) == "Hello\r\nworld"


@pytest.mark.parametrize("kex", ["mlkem768x25519-sha256", "curve25519-sha256@libssh.org"])
def test_ssh_key_exchange_and_response(checkmyip_module, monkeypatch, kex):
    monkeypatch.setattr(checkmyip_module, "log", lambda message: None, raising=False)
    server_socket, client_socket = socket.socketpair()
    address = {"ip": "192.0.2.1", "port": 1234, "family": "ipv4", "hostname": "example"}

    with ThreadPoolExecutor(max_workers=1) as executor:
        server = executor.submit(checkmyip_module.ssh_talker, server_socket, address)
        with paramiko.Transport(client_socket) as client:
            client.get_security_options().kex = (kex,)
            client.start_client(timeout=10)
            client.auth_none("test")
            with client.open_session(timeout=10) as channel:
                channel.settimeout(10)
                channel.invoke_shell()
                channel.sendall(b"\n")
                chunks = []
                while chunk := channel.recv(4096):
                    chunks.append(chunk)
            response = json.loads(b"".join(chunks))
            assert response["protocol"] == "ssh"
            assert response["ip"] == "192.0.2.1"
        server.result(timeout=10)


def test_start_rejects_missing_mlkem(checkmyip_module, monkeypatch):
    monkeypatch.setattr(checkmyip_module.KexMLKEM768X25519, "is_available", lambda: False)
    with pytest.raises(RuntimeError, match="ML-KEM"):
        checkmyip_module.start()
