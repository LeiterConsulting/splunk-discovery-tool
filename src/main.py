"""Discovery's shared startup path for installers and direct launches."""

import os
from ipaddress import ip_address
import socket

import uvicorn

from app_version import APP_VERSION
from config_manager import ConfigRecoveryError


def _has_local_listener(port: int) -> bool:
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        try:
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.3)
                if probe.connect_ex((address, port)) == 0:
                    return True
        except OSError:
            continue
    return False


def _is_port_available(port: int, host: str = "127.0.0.1") -> bool:
    # macOS can otherwise accept a wildcard bind over a running loopback listener.
    if _has_local_listener(port):
        return False
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.bind((host, port))
            return True
    except OSError:
        return False


def _resolve_startup_port(preferred_port: int, max_scan_ports: int = 20, *, host: str = "127.0.0.1") -> int:
    if type(preferred_port) is not int or not 1 <= preferred_port <= 65535:
        raise ValueError("Choose a Discovery port between 1 and 65535.")
    last = min(65535, preferred_port + max_scan_ports)
    for candidate in range(preferred_port, last + 1):
        if _is_port_available(candidate, host):
            return candidate
    raise ValueError(f"Cannot bind Discovery to {host} on ports {preferred_port} through {last}.")


def _bind_host(config, accounts, override=None):
    """A 3.x wildcard was the default, so it cannot establish operator intent."""
    host = override if override is not None else config.server.host
    if host == "localhost":
        host = "127.0.0.1"
    try:
        address = ip_address(host)
    except ValueError:
        raise ValueError("Use a numeric Discovery bind address or localhost.") from None
    if address.is_loopback:
        return str(address)
    security = config.security
    if override is None and (address.is_unspecified or security.auth_enabled is not True):
        print("Using loopback for the legacy bind setting. Enable sign-in and set DISCOVERY_BIND_HOST for network access.")
        return "127.0.0.1"
    if security.auth_enabled is not True:
        raise ValueError("Network access requires sign-in. Complete setup on loopback first.")
    if security.auth_provider == "local_password":
        if not accounts.network_admin_ready():
            raise ValueError("Complete local administrator setup and change the initial password on loopback first.")
    elif security.auth_provider == "oidc":
        oidc = security.oidc
        if not all(value and value.strip() for value in (oidc.issuer_url, oidc.client_id, oidc.client_secret)):
            raise ValueError("Complete OIDC setup on loopback before enabling network access.")
    else:
        raise ValueError("Configure a supported sign-in provider on loopback first.")
    return str(address)


def main():
    try:
        from web_app import app, config_manager, security_manager

        config = config_manager.get()
        host = _bind_host(config, security_manager, os.environ.get("DISCOVERY_BIND_HOST"))
        port = _resolve_startup_port(config.server.port, host=host)
    except (ConfigRecoveryError, ValueError) as error:
        raise SystemExit(str(error)) from None

    address = ip_address(host)
    app.state.fixed_sign_in = not address.is_loopback
    app.state.default_four = True
    if port != config.server.port:
        print(f"Preferred port {config.server.port} unavailable; using fallback port {port}")
    display = ("127.0.0.1" if address.version == 4 else "::1") if address.is_unspecified else host
    url_host = f"[{display}]" if ":" in display else display
    print(f"Splunk Discovery Tool {APP_VERSION}")
    print(f"Listen address: {host} port {port}")
    print(f"Web Interface: http://{url_host}:{port}/?ui=4", flush=True)
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
