import pytest

from inventory.rules import ServerLine, is_valid_address, parse_server_lines


@pytest.mark.parametrize(
    "value", ["192.0.2.1", "2001:db8::1", "web-1", "web_1.example.com", "a" * 63 + ".example.com"]
)
def test_valid_addresses(value):
    assert is_valid_address(value)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "192.0.2.300",
        "192.0.2",
        "-oProxyCommand=x",
        "web 1",
        "web-1.",
        "web..example.com",
        "$(id)",
        "user@web-1",
        "web-1\n",
        "a" * 64 + ".example.com",
        "a." * 127 + "com",
    ],
)
def test_invalid_addresses(value):
    assert not is_valid_address(value)


def test_lines_are_parsed():
    text = "# name, address, port\n\nweb 1, 192.0.2.1\r\n"
    text += "web-2;web-2.example.com;2222\ndb\t2001:db8::1\t\n"
    assert parse_server_lines(text) == (
        [
            ServerLine(3, "web 1", "192.0.2.1", 22),
            ServerLine(4, "web-2", "web-2.example.com", 2222),
            ServerLine(5, "db", "2001:db8::1", 22),
        ],
        [],
    )


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ("web-1", "expected a name, an address"),
        ("web-1, 192.0.2.1, 22, x", "expected a name, an address"),
        (", 192.0.2.1", "the name must have"),
        ("x" * 101 + ", 192.0.2.1", "the name must have"),
        ("web-1, 192.0.2.300", "the address is neither"),
        ("web-1, 192.0.2.1, 0", "the port must be"),
        ("web-1, 192.0.2.1, 65536", "the port must be"),
        ("web-1, 192.0.2.1, ssh", "the port must be"),
        ("OK, 192.0.2.9", "same name as line 1"),
    ],
)
def test_invalid_lines_are_numbered(line, message):
    lines, errors = parse_server_lines(f"ok, 192.0.2.1\n{line}")
    assert [item.name for item in lines] == ["ok"]
    assert len(errors) == 1 and errors[0].startswith("Line 2: ") and message in errors[0]


def test_empty_list():
    assert parse_server_lines("\n# comment\n") == ([], ["The list is empty."])
