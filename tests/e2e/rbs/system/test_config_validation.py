"""E2E tests for startup fail-fast on invalid `rest.trusted_proxy.addrs` entries."""

from helpers.rbs_server import RbsServer
import pytest

pytestmark = [pytest.mark.e2e, pytest.mark.rbs]


@pytest.mark.parametrize(
    "entry,expected",
    [
        ("not-an-ip", "is not a valid IP or ip:port"),
        ("   ", "is empty"),
        ("10.0.0.256", "is not a valid IP or ip:port"),
    ],
    ids=["unparsable-hostname", "whitespace-only", "invalid-octet"],
)
def test_invalid_trusted_proxy_entry_fails_startup(
    rbs_server: RbsServer, isolated_http_port: int, entry: str, expected: str
) -> None:
    """An unparsable trusted-proxy entry must abort startup instead of silently never matching."""
    listen = f"127.0.0.1:{isolated_http_port}"
    config = rbs_server.write_config(
        listen_addr=listen,
        https_enabled=False,
        trusted_proxy_addrs=[entry],
    )
    rbs_server.start(config)
    exit_code, log = rbs_server.wait_for_exit()
    assert exit_code != 0, f"server must fail fast on invalid trusted_proxy entry, log:\n{log}"
    assert "rest.trusted_proxy.addrs" in log, f"panic must identify the offending field, log:\n{log}"
    assert expected in log, f"panic must explain the violation, log:\n{log}"


def test_vault_mount_path_dot_segment_fails_startup(
    rbs_server: RbsServer, isolated_http_port: int
) -> None:
    """A '.'/'..' segment in the vault mount_path must abort startup, not fail every request with a client 400."""
    listen = f"127.0.0.1:{isolated_http_port}"
    config = rbs_server.write_config(
        listen_addr=listen,
        https_enabled=False,
        openbao_base_url="http://127.0.0.1:8200",
        vault_mount_path="secret/../sys",
    )
    rbs_server.start(config)
    exit_code, log = rbs_server.wait_for_exit()
    assert exit_code != 0, f"server must fail fast on dot-segment mount_path, log:\n{log}"
    assert "mount_path must not contain" in log, f"panic must identify the offending field, log:\n{log}"
