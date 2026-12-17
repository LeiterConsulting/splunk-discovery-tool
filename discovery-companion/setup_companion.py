"""Inspect one installed Companion. Setup requires an explicit action and verified management TLS."""

import argparse
import base64
import getpass
import json
import ssl
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from package_lab import APP, VERSION, definitions

CATALOG = "/services/mcp_tools"
STATUS = f"/services/{APP}/operator/status"
CONFIG = f"/servicesNS/nobody/{APP}/configs/conf-{APP}"
QUERY = {"output_mode": "json"}


def read(client, path, **params):
    return client.get(path, params={**QUERY, **params}).raise_for_status().json()


def check_catalog(client):
    """Match the actual execution contract before touching any registration."""
    tools = read(client, CATALOG)["tools"]
    enabled = {t["tool_id"] for t in read(client, CATALOG, enabled_tools="true")["enabled_tools"]}
    result = []
    for spec in definitions():
        name = spec["name"]
        ids = {f"{APP}:{name}", f"{APP}:{APP}_{name}"}
        matches = [t for t in tools if t["tool_id"] in ids or t["name"] == f"{APP}_{name}"]
        tool = matches[0] if matches else {}
        if matches and (len(matches) != 1 or tool.get("tool_id") not in ids
                        or {"required": [], **(tool.get("inputSchema") or {})} != spec["inputSchema"]
                        or any(tool.get("_meta", {}).get(k) != spec["_meta"][k] for k in ("execution", "external_app_id"))):
            raise ValueError(f"Check the conflicting definition for {name}. No replacement attempted.")
        result.append((spec, tool.get("tool_id"), tool.get("tool_id") in enabled))
    return result


def configure_transport(client, server_name, port, ca):
    fields = {"server_name": server_name, "management_port": str(port), "ca_der_base64": ""}
    if ca:
        pem = Path(ca).read_text(encoding="ascii").strip()
        if pem.count("-----BEGIN ") != 1 or pem.count("-----END ") != 1:
            raise ValueError("Use one public CA certificate.")
        der = ssl.PEM_cert_to_DER_cert(pem)
        ssl.create_default_context(cadata=der)
        fields["ca_der_base64"] = base64.b64encode(der).decode("ascii")
    client.post(CONFIG + "/transport", params=QUERY, data=fields).raise_for_status()
    if read(client, STATUS).get("native_tls") != "verified":
        raise ValueError("Local management TLS could not be verified. Check the certificate name, port and CA.")


def setup(client, action, host, port, ca):
    status = read(client, STATUS)
    if action == "status":
        return status
    if status.get("handler_build") != status["app"]["build"]:
        raise ValueError("An older operator handler is still active. Verify the upgrade before setup.")
    if status["app"]["version"] != VERSION:
        raise ValueError("Install the matching Companion archive before setup.")
    if status["pilot"]["mode"] != "off":
        raise ValueError("Set pilot mode to off before changing the installation.")
    catalog = check_catalog(client)
    if action == "configure-tls":
        configure_transport(client, host, port, ca)
    elif action == "register":
        for spec, tool_id, _ in catalog:
            if not tool_id:
                client.post(CATALOG, json=spec).raise_for_status()
        if any(not tool_id for _, tool_id, _ in check_catalog(client)):
            raise ValueError("Registration was incomplete. Check the operator page before continuing.")
    elif action == "enable-tools":
        if status.get("native_tls") != "verified" or any(not key for _, key, _ in catalog):
            raise ValueError("Verify TLS and register all five tools first.")
        for _, tool_id, enabled in catalog:
            if not enabled:
                client.post(CATALOG, json={"tool_id": tool_id, "enabled": True}).raise_for_status()
        if not all(enabled for _, _, enabled in check_catalog(client)):
            raise ValueError("Check tool enablement on the operator page.")
    else:
        raise ValueError("Unsupported setup action.")
    return read(client, STATUS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin", help="Direct management origin, e.g. https://splunk.example.org:8089")
    parser.add_argument("action", choices=["status", "configure-tls", "register", "enable-tools"], default="status", nargs="?")
    parser.add_argument("--ca", type=Path, help="Single public CA certificate, otherwise use system trust")
    args = parser.parse_args()
    url = urlsplit(args.origin)
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.path not in ("", "/")
            or url.query or url.fragment):
        parser.error("Use a direct HTTPS management origin without credentials or a path.")
    try:
        context = ssl.create_default_context(cafile=args.ca)
        token = getpass.getpass("Splunk management bearer token: ").strip()
        if not token:
            parser.error("A management bearer token is required.")
        with httpx.Client(base_url=args.origin, verify=context, timeout=20, trust_env=False,
                          headers={"Authorization": f"Bearer {token}"}) as client:
            print(json.dumps(setup(client, args.action, url.hostname, url.port or 443, args.ca), indent=2))
    except httpx.HTTPStatusError as exc:
        parser.error(f"Splunk returned HTTP {exc.response.status_code}. Check app installation and admin access.")
    except (httpx.HTTPError, OSError, KeyError, ValueError) as exc:
        parser.error(str(exc) if type(exc) is ValueError else "Could not verify setup. Check TLS and operator status.")


if __name__ == "__main__":
    main()
