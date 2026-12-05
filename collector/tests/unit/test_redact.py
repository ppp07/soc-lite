import time

import pytest

from soc_collector.redact import MAX_ARGS_CHARS, REDACTED, redact_command

# Unmistakably synthetic, and built from parts so no real-looking header sits in the source.
FAKE_BEARER = "FAKE" + "-bearer-" + "not-a-real-token"


@pytest.mark.parametrize(
    ("command", "secret"),
    [
        ("mysql --password=hunter2 -h db", "hunter2"),
        ("mysql --password hunter2 -h db", "hunter2"),
        ("curl --token abc123def -s url", "abc123def"),
        ("tool --api-key=AKIA12345 run", "AKIA12345"),
        ("tool --client-secret s3cr3tvalue", "s3cr3tvalue"),
        ("mysql -pMyS3cret db", "MyS3cret"),
        ("env DB_PASSWORD=topsecret run", "topsecret"),
        ("env API_TOKEN=xyz987 run", "xyz987"),
        ("git clone https://user:p4ssw0rd@host/repo.git", "p4ssw0rd"),
        (
            "curl -H 'Authorization: " + "Bearer " + FAKE_BEARER + "' url",
            FAKE_BEARER,
        ),
        ("deploy --key " + "0123456789abcdef" * 3, "0123456789abcdef" * 3),
        ("tool " + "eyJhbGciOiJIUzI1NiJ9" + "abcdefghij" * 3, "eyJhbGciOiJIUzI1NiJ9" + "abcdefghij" * 3),
    ],
)  # fmt: skip
def test_secrets_are_redacted(command: str, secret: str) -> None:
    out = redact_command(command)
    assert secret not in out
    assert REDACTED in out


@pytest.mark.parametrize(
    "command",
    ["ls -la /root", "systemctl restart nginx", "ssh -p 22 host", "apt install -y curl", "id"],
)
def test_ordinary_commands_are_untouched(command: str) -> None:
    assert redact_command(command) == command


def test_output_is_bounded_and_fast_on_hostile_input() -> None:
    start = time.perf_counter()
    for hostile in (
        "--password " * 2000,
        "a" * 8000,
        "A_PASS=" * 1500,
        "-" * 8000,
        "http://" + "a:" * 3000,
    ):
        assert len(redact_command(hostile)) <= MAX_ARGS_CHARS
    assert time.perf_counter() - start < 1.0
