"""Resolve pilot index eligibility with the forwarded Splunk user's native roles."""

import hashlib
import json
import re
from urllib.parse import quote

from discovery_lab import LabError

INDEX = re.compile(r"[a-z0-9_][a-z0-9_-]{0,79}", re.ASCII)
PATTERN = re.compile(r"[a-z0-9_*][a-z0-9_*-]{0,79}", re.ASCII)
ROLE_FIELDS = (
    "srchFilter", "imported_srchFilter", "srchTimeWin", "imported_srchTimeWin",
    "srchTimeEarliest", "imported_srchTimeEarliest", "fieldFilterLimit",
    "srchIndexesAllowed", "imported_srchIndexesAllowed", "srchIndexesDisallowed", "imported_srchIndexesDisallowed",
    "srchFederatedProvidersAllowed", "imported_srchFederatedProvidersAllowed",
    "srchFederatedProvidersDisallowed", "imported_srchFederatedProvidersDisallowed",
)


def matches(index, patterns):
    for pattern in patterns:
        if not isinstance(pattern, str) or not PATTERN.fullmatch(pattern):
            raise LabError(503, "index_access_unverified")
        if index.startswith("_") == pattern.startswith("_") and re.fullmatch(
            re.escape(pattern).replace(r"\*", ".*"), index
        ):
            return True
    return False


def one_entry(payload):
    entries = payload.get("entry", [])
    if len(entries) != 1:
        raise LabError(503, "index_access_unverified")
    return entries[0]


class IndexAccess:
    def __init__(self, native, roles, approved_indexes):
        self.native = native
        self.roles = roles
        self.approved_indexes = approved_indexes

    def policies(self):
        try:
            if not isinstance(self.roles, list) or not self.roles or len(self.roles) > 32:
                raise LabError(503, "index_access_unverified")
            policies = {}
            for role in sorted(set(self.roles)):
                item = one_entry(self.native.request("/services/authorization/roles/" + quote(role, safe="")))
                if item.get("name") != role:
                    raise LabError(503, "index_access_unverified")
                content = item["content"]
                policies[role] = {
                    key: value for key, value in content.items()
                    if key in ROLE_FIELDS or key.startswith(("fieldFilter-", "imported_fieldFilter-"))
                }
            return policies
        except LabError:
            raise
        except Exception as exc:
            raise LabError(503, "index_access_unverified") from exc

    @staticmethod
    def patterns(policies, field):
        values = []
        for role in policies.values():
            for name in (field, "imported_" + field):
                patterns = role.get(name, [])
                if not isinstance(patterns, list):
                    raise LabError(503, "index_access_unverified")
                values.extend(patterns)
        return values

    def resolve(self, indexes):
        policies = self.policies()
        providers = self.patterns(policies, "srchFederatedProvidersAllowed")
        if matches("local", self.patterns(policies, "srchFederatedProvidersDisallowed")):
            return [], None
        if not matches("local", providers):
            # Splunk 10.2 distinguishes an empty transparent-provider list from
            # an explicit restriction. Later releases can deny local access on [].
            if providers or not all("srchFederatedProvidersAllowed" in p for p in policies.values()):
                return [], None
            try:
                server = one_entry(self.native.request("/services/server/info"))
                version = server["content"]["version"]
            except Exception as exc:
                raise LabError(503, "index_access_unverified") from exc
            if not isinstance(version, str) or not re.fullmatch(r"10[.]2[.][0-9]+", version):
                return [], None
        allowed = self.patterns(policies, "srchIndexesAllowed")
        disallowed = self.patterns(policies, "srchIndexesDisallowed")
        eligible = []
        for index in indexes:
            if index not in self.approved_indexes or not matches(index, allowed) or matches(index, disallowed):
                continue
            try:
                entity = one_entry(self.native.request("/services/data/indexes/" + quote(index, safe="")))
            except Exception as exc:
                raise LabError(503, "index_access_unverified") from exc
            fields = entity.get("content", {})
            if entity.get("name") == index and fields.get("datatype") == "event" and fields.get("disabled") in (False, "0"):
                eligible.append(index)
        digest = hashlib.sha256(json.dumps(policies, sort_keys=True).encode()).hexdigest()
        return eligible, digest

    def require(self, index):
        if index not in self.approved_indexes:
            raise LabError(403, "index_unavailable")
        eligible, digest = self.resolve([index])
        if index not in eligible:
            raise LabError(403, "index_unavailable")
        return digest
