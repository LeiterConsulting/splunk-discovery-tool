"""Conservative row coverage checks shared by inventory and evidence plugins."""


def _flag(value, expected):
    if type(value) in (bool, int):
        return value == int(expected)
    return isinstance(value, str) and value.strip().lower() in (
        ("1", "true") if expected else ("0", "false")
    )


def rows_confirmed(rows, *envelopes):
    """Require affirmative completion, no contradictory metadata and all returned rows."""
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        return False
    confirmed = False
    for layer in envelopes:
        if not isinstance(layer, dict):
            return False
        if "complete" in layer:
            if layer["complete"] is not True:
                return False
            confirmed = True
        if any(
            layer.get(key)
            for key in (
                "error",
                "error_message",
                "warnings",
                "messages",
                "unparsed_parts",
            )
        ):
            return False
        if any(
            key in layer and not _flag(layer[key], False)
            for key in (
                "preview",
                "partial",
                "truncated",
                "isError",
                "isFailed",
                "isFinalized",
                "isPreview",
                "isPartial",
                "isTruncated",
                "timed_out",
                "sampled",
                "is_failed",
                "is_finalized",
                "is_partial",
                "is_truncated",
            )
        ):
            return False
        if any(
            key in layer and not _flag(layer[key], True)
            for key in ("isDone", "is_done")
        ):
            return False
        if any(
            str(layer.get(key, "DONE")).upper() != "DONE"
            for key in ("dispatchState", "dispatch_state")
        ):
            return False
        if str(layer.get("status", "ok")).lower() not in (
            "ok",
            "success",
            "complete",
            "completed",
            "done",
        ):
            return False
        if str(layer.get("status_code", layer.get("statusCode", 200))) != "200":
            return False
        if "total_rows" in layer and str(layer["total_rows"]) != str(len(rows)):
            return False
    return confirmed
