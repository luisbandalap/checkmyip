import importlib.util
import os
from pathlib import Path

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
