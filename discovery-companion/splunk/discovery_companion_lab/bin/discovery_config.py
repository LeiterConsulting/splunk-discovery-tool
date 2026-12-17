"""Read the companion's shipped metadata and local pilot policy."""

from configparser import ConfigParser
from pathlib import Path
import re

from discovery_access import INDEX
from discovery_lab import LabError

APP_ROOT = Path(__file__).resolve().parent.parent
APP_ID = "discovery_companion_lab"
CONTRACT_VERSION = "1"


def app_info():
    parser = ConfigParser(interpolation=None)
    parser.read(APP_ROOT / "default" / "app.conf", encoding="utf-8")
    return {"version": parser["launcher"]["version"], "build": parser["install"].getint("build")}


def configuration():
    parser = ConfigParser(interpolation=None)
    parser.read([APP_ROOT / layer / f"{APP_ID}.conf" for layer in ("default", "local")], encoding="utf-8")
    return parser


def transport_settings():
    config = configuration()["transport"]
    name = config.get("server_name", "").strip()
    port = config.getint("management_port", 8089)
    if (not 1 <= port <= 65535 or not name or len(name) > 253 or
            any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in name.split("."))):
        raise ValueError("Configure the local management certificate identity and port")
    return name, port, config.get("ca_der_base64", "").strip()


def settings():
    pilot = configuration()["pilot"]
    mode = pilot.get("mode", "off")
    users = {user.strip() for user in pilot.get("allowed_users", "").split(",") if user.strip()}
    indexes = sorted({index.strip() for index in pilot.get("allowed_indexes", "").split(",") if index.strip()})
    if mode not in {"off", "probe", "enabled"} or len(indexes) > 50 or any(not INDEX.fullmatch(i) for i in indexes):
        raise LabError(503, "pilot_settings_invalid")
    return mode, users, indexes
