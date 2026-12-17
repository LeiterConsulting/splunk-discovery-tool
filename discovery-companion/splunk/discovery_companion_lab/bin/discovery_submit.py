"""Single-send, TLS-verified native dispatch to the local Splunk management endpoint."""

import base64
import http.client
import json
import re
import socket
import ssl
from contextlib import closing
from urllib.parse import urlencode

from discovery_config import transport_settings


class LoopbackHTTPS(http.client.HTTPSConnection):
    def connect(self):
        # Connect only to local splunkd, while verifying the configured certificate identity.
        sock = socket.create_connection(("127.0.0.1", self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def connection(timeout=12):
    name, port, cert = transport_settings()
    if cert:
        pem = ssl.DER_cert_to_PEM_cert(base64.b64decode(cert, validate=True))
        context = ssl.create_default_context(cadata=pem)
    else:
        context = ssl.create_default_context()
    return LoopbackHTTPS(name, port, timeout=timeout, context=context)


def transport_state():
    """Test only the local TLS handshake. No HTTP request or session credential."""
    try:
        with closing(connection(timeout=3)) as channel:
            channel.connect()
        return "verified"
    except (ValueError, OSError, TypeError):
        return "unverified"


def submit_once(token, fields):
    query = urlencode({"output_mode": "json", "id": fields["id"]})
    return post_once(token, f"/services/search/jobs?{query}", fields).get("sid")


def cancel_once(token, sid):
    if not re.fullmatch(r"discovery_freshness_[0-9a-f]{40}", sid):
        raise ValueError("Cancel requires a companion-owned job ID")
    post_once(token, f"/services/search/jobs/{sid}/control?output_mode=json", {"action": "cancel"})


def post_once(token, path, fields):
    with closing(connection()) as channel:
        channel.request("POST", path, body=urlencode(fields), headers={
            "Authorization": f"Splunk {token}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        })
        response = channel.getresponse()
        if response.status not in (200, 201, 204):
            raise ValueError("Native operation was not acknowledged")
        body = response.read(4096)
        return json.loads(body) if body else {}
