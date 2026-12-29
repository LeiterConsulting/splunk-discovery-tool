"""Verify a fixed-check Companion reply separately from the ordinary SPL adapter."""

import hashlib
import json
import secrets

from capabilities.plugin_checks import CheckFailure, read_receipt
from capabilities.tools.dashboards import (
    USER_INFO_TOOL,
    call_tool,
    parse_splunk_username,
)
from mcp_receipt import rows_confirmed

TOOL = "discovery_companion_lab_run_evidence_check"
FIELDS = {
    "schema_version",
    "request_id",
    "check_id",
    "query_sha256",
    "earliest_epoch",
    "latest_epoch",
}
TOOL_NAMES = frozenset({TOOL, "run_evidence_check"})
ERRORS = {
    "evidence_disabled": (
        403,
        "Ask the Splunk administrator to enable evidence checks for this account.",
    ),
    "check_version_mismatch": (
        409,
        "The installed plugin and Companion check versions differ.",
    ),
    "incomplete_inventory": (
        409,
        "The inventory changed, exceeded its limit or could not be read completely.",
    ),
    "search_timeout": (
        504,
        "The search timed out. Review the window before trying a narrower search.",
    ),
    "dispatch_unconfirmed": (
        502,
        "Splunk did not confirm dispatch. Check the job before running again.",
    ),
    "bounds_unverified": (
        502,
        "Splunk could not confirm the exact reviewed search and limits.",
    ),
    "window_mismatch": (
        409,
        "The job returned a different time window. No finding was recorded.",
    ),
}


def require(condition):
    if not condition:
        raise CheckFailure(
            "Companion did not return a verifiable completion receipt. Coverage is unknown."
        )


def arguments(pack, window):
    return {
        "schema_version": "1",
        "request_id": secrets.token_hex(16),
        "check_id": pack["id"],
        "query_sha256": hashlib.sha256(pack["query"].encode()).hexdigest(),
        "earliest_epoch": str(window["earliest_epoch"] or 0),
        "latest_epoch": str(window["latest_epoch"] or 0),
    }


def _unwrap(reply):
    require(isinstance(reply, dict) and reply.get("http_status") == 200)
    body = reply.get("body")
    require(isinstance(body, dict) and not body.get("error"))
    result = body.get("result")
    require(isinstance(result, dict))
    if result.get("isError") is True:
        for item in result.get("content") or []:
            try:
                code = json.loads(item["text"])["code"]
            except (KeyError, TypeError, ValueError):
                continue
            if isinstance(code, str) and code in ERRORS:
                status, message = ERRORS[code]
                raise CheckFailure(message, status)
        require(False)
    envelope = result.get("structuredContent")
    require(
        isinstance(envelope, dict)
        and envelope.get("truncated") is False
        and type(envelope.get("total_rows")) is int
        and envelope["total_rows"] == 1
    )
    rows = envelope.get("results")
    require(isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict))
    receipt = rows[0]
    require(
        receipt.get("complete") is True
        and rows_confirmed(rows, body, result, envelope, receipt)
    )
    return receipt


def validate(reply, args, principal, window):
    receipt = _unwrap(reply)
    require(
        set(receipt) == FIELDS | {"principal", "kind", "complete", "proof", "aggregate"}
    )
    require(
        principal
        and receipt["principal"] == principal
        and receipt["kind"] == window["kind"]
    )
    require(all(receipt[k] == args[k] for k in FIELDS))
    row, proof = receipt["aggregate"], receipt["proof"]
    require(isinstance(row, dict) and isinstance(proof, dict))
    if window["kind"] == "settings":
        total = proof.get("total")
        require(
            type(total) is int
            and 0 <= total <= 5000
            and type(row.get("inspected_count")) is int
            and row["inspected_count"] == total
        )
        expected = dict(
            total=total, page_size=200, pages=max(1, (total + 199) // 200), stable=True
        )
    else:
        expected = dict(
            dispatch_state="DONE",
            result_count=1,
            preview=False,
            finalized=False,
            failed=False,
            earliest_epoch=window["earliest_epoch"],
            latest_epoch=window["latest_epoch"],
        )
    require(
        set(proof) == set(expected)
        and all(
            type(proof[k]) is type(v) and proof[k] == v for k, v in expected.items()
        )
    )
    response = {
        "result": {
            "structuredContent": {"complete": receipt["complete"], "results": [row]}
        }
    }
    rows, complete, status = read_receipt(response, window)
    require(complete)
    return (
        rows,
        complete,
        status,
        {
            "source": "companion",
            "verified": True,
            "request_id": args["request_id"],
            "kind": window["kind"],
            "proof": proof,
            "query_sha256": args["query_sha256"],
        },
    )


async def execute(mcp, catalog, pack, window, guard):
    schema = (catalog.get("schemas") or {}).get(TOOL)
    require(
        catalog.get("ok")
        and not catalog.get("error")
        and USER_INFO_TOOL in catalog["tools"]
    )
    require(isinstance(schema, dict) and schema.get("type") == "object")
    props = schema.get("properties")
    required = schema.get("required")
    require(
        isinstance(props, dict)
        and set(props) == FIELDS
        and isinstance(required, list)
        and len(required) == len(FIELDS)
        and all(k in required for k in FIELDS)
        and all(
            isinstance(v, dict) and v.get("type") == "string" for v in props.values()
        )
    )
    if not mcp.url.startswith("https://") or mcp.verify_ssl is not True:
        raise CheckFailure(
            "Verify the connection certificate before requesting Companion evidence.",
            409,
        )
    user = await call_tool(mcp, USER_INFO_TOOL, {}, 8)
    principal = (
        parse_splunk_username(user.get("body"))
        if user.get("http_status") == 200
        else None
    )
    require(principal)
    args = arguments(pack, window)
    guard()
    # Never retry or fall back to a second search after a lost or rejected reply.
    reply = await call_tool(mcp, TOOL, args, 25)
    guard()
    return validate(reply, args, principal, window)
