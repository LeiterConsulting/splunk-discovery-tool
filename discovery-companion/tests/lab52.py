"""Lab 52 MCP verification using Discovery's transport and native Splunk readback."""

import asyncio
import json
import re
import time
from datetime import datetime, timezone
from decimal import Decimal
from unittest.mock import patch
from uuid import uuid4

PREFIX = "discovery_companion_lab_"
VERSION = {"schema_version": "1"}
SID = re.compile(r"discovery_freshness_[0-9a-f]{40}")


def utc(seconds):
    return datetime.fromtimestamp(float(seconds), timezone.utc).isoformat().replace("+00:00", "Z")


def epoch(value):
    return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())


def request_id():
    return f"{int(time.time())}-{uuid4().hex}"


def receipt(body):
    result = body.get("result", {})
    if body.get("error") or result.get("isError"):
        raise RuntimeError(f"Lab MCP call failed: {error_code(body)}")
    envelope = result.get("structuredContent", {})
    rows = envelope.get("results", [])
    if envelope.get("truncated") is not False or len(rows) != 1:
        raise RuntimeError("Unexpected Lab MCP receipt envelope")
    return rows[0]


def error_code(body):
    for item in body.get("result", {}).get("content", []):
        try:
            payload = json.loads(item["text"])
        except (ValueError, KeyError, TypeError):
            continue
        code = payload.get("code") if isinstance(payload, dict) else None
        if isinstance(code, str) and re.fullmatch(r"[a-z_]+", code):
            return code
    return "unclassified"


class MCP:
    def __init__(self, call_tool, profile):
        self.call_tool = call_tool
        self.profile = profile

    async def raw(self, name, args):
        result = await self.call_tool(self.profile, PREFIX + name, args, 20)
        if result["http_status"] != 200:
            raise RuntimeError(f"MCP transport failed: {result['error']}")
        return result["body"]

    async def call(self, name, args):
        return receipt(await self.raw(name, args))

    async def check_error(self, name, args, code):
        body = await self.raw(name, args)
        assert body["result"]["isError"] and error_code(body) == code, error_code(body)

    async def lost_start(self, args):
        import httpx

        delivered = None
        original_post = httpx.AsyncClient.post

        async def drop_start_reply(client, url, **kwargs):
            nonlocal delivered
            response = await original_post(client, url, **kwargs)
            assert str(url) == self.profile.url and kwargs["json"]["params"]["name"] == PREFIX + "start_index_freshness"
            delivered = receipt(response.json())
            raise httpx.ReadTimeout("Harness suppressed one accepted MCP Start reply")

        with patch.object(httpx.AsyncClient, "post", drop_start_reply):
            lost = await self.call_tool(self.profile, PREFIX + "start_index_freshness", args, 20)
        assert delivered and delivered["status"] == "accepted" and lost["timed_out"]
        return delivered

    async def finish(self, args, accepted):
        key = {**VERSION, "request_id": args["request_id"]}
        for _ in range(12):
            reply = await self.call("get_index_freshness_status", key)
            assert reply["job_ref"] == accepted["job_ref"]
            if reply["status"] != "running":
                break
            await asyncio.sleep(.5)
        assert reply["status"] == "complete", reply.get("code", reply["status"])
        return reply


def independent_aggregate(client, args):
    # Companion measures local events. A distributed search can agree on count
    # and still return a different latest event for the same time window.
    if not re.fullmatch(r"[a-z0-9_][a-z0-9_-]{0,79}", args["index"], re.ASCII):
        raise ValueError("Expected a single local index")
    search = f'search index="{args["index"]}" splunk_server=local | stats count AS event_count max(_time) AS latest_event_at'
    response = client.post("/services/search/jobs", params={"output_mode": "json"}, data={
        "exec_mode": "oneshot", "search": search, "earliest_time": epoch(args["earliest_utc"]),
        "latest_time": epoch(args["latest_utc"]), "max_time": "15", "allow_partial_results": "false",
        "sample_ratio": "1", "enable_lookups": "false",
    })
    response.raise_for_status()
    payload = response.json()
    assert not payload.get("messages"), "Independent aggregate raised diagnostics"
    row, = payload["results"]
    count = int(row["event_count"])
    stamp = row.get("latest_event_at")
    assert (count == 0 and stamp is None) or (count > 0 and stamp is not None)
    return {"source": "final", "total_rows": 1, "event_count": count,
            "latest_event_at": utc(Decimal(stamp)) if stamp is not None else None}


def native_job(client, reply):
    sid = reply["job_ref"]
    assert SID.fullmatch(sid)
    result = client.get(f"/services/search/jobs/{sid}", params={"output_mode": "json"})
    result.raise_for_status()
    job, = result.json()["entry"]
    content = job["content"]
    assert job["acl"]["owner"] == reply["principal"] and content["sid"] == sid
    assert content["dispatchState"] == "DONE" and not content["isFinalized"] and not content["isFailed"]
    assert content["request"]["max_time"] == str(reply["bounds"]["server_max_runtime_seconds"])
    assert content["request"]["allow_partial_results"] == "false" and content["request"]["sample_ratio"] == "1"
    assert epoch(content["earliestTime"]) == epoch(reply["bounds"]["earliest_utc"])
    assert epoch(content["latestTime"]) == epoch(reply["bounds"]["latest_utc"])
    return {"owner": reply["principal"], "published": job["published"], "native_state": content["dispatchState"],
            "earliest_utc": reply["bounds"]["earliest_utc"], "latest_utc": reply["bounds"]["latest_utc"],
            "max_time": content["request"]["max_time"]}


def audit_counts(client, sid):
    assert SID.fullmatch(sid)
    query = (
        f'search (index=_audit OR index=_internal) "{sid}" '
        '| eval clean_sid=replace(search_id,"\'","") '
        '| eval submits=if(index="_internal" AND match(_raw,"POST /services/search/jobs[?]"),1,0) '
        f'| eval completed=if(index="_audit" AND action="search" AND info="completed" AND clean_sid="{sid}",1,0) '
        '| stats sum(completed) as execution_count sum(submits) as submit_count'
    )
    for _ in range(12):
        response = client.post("/services/search/jobs", params={"output_mode": "json"}, data={
            "search": query, "exec_mode": "oneshot", "earliest_time": "-12m", "latest_time": "now",
            "max_time": "12", "enable_lookups": "false",
        })
        response.raise_for_status()
        rows = response.json()["results"]
        counts = rows[0] if rows else {}
        if counts.get("execution_count") not in (None, "0") and counts.get("submit_count") not in (None, "0"):
            break
        time.sleep(3)
    return {key: int(counts.get(key) or 0) for key in ("execution_count", "submit_count")}
