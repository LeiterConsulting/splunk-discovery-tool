"""Small transformations that can be copied without the Discovery runtime."""

from html import escape

from .tools import saved_rows


def compare(before, after):
    """EX-06. Compare definitions shared by two same-scope, same-principal teaching reports."""
    def definitions(report):
        output = {}
        for obj in saved_rows(report):
            key = obj["app"], obj["name"]
            if not obj["search"].strip():
                raise ValueError("Missing search definition")
            output[key] = obj["search"]
        return output

    left, right = definitions(before), definitions(after)
    return {
        "changed_spl": sorted([*key] for key in left.keys() & right.keys() if left[key] != right[key]),
        "only_before": sorted(map(list, left.keys() - right.keys())),
        "only_after": sorted(map(list, right.keys() - left.keys())),
    }


def failure_chart(rows):
    """EX-07. Semantic HTML bars on one common scale. Names are untrusted text."""
    if not rows or any(type(row["failures"]) is not int or row["failures"] < 0 for row in rows):
        raise ValueError("Expected rows with nonnegative failure counts")
    maximum = max(1, max(row["failures"] for row in rows))
    items = []
    for row in rows:
        failures = row["failures"]
        items.append(f'<li>{escape(row["service"])} <meter min="0" max="{maximum}" '
                     f'value="{failures}" aria-label="Failures"></meter> {failures}</li>')
    return "<figure><figcaption>Failures by service</figcaption><ul>" + "".join(items) + "</ul></figure>"


def aggregate_context(measurement):
    """EX-11. Build a new, minimal payload. Never forward arbitrary fields."""
    totals = {key: measurement[key] for key in ("requests", "failures")}
    if (any(type(value) is not int for value in totals.values())
            or not 0 <= totals["failures"] <= totals["requests"]):
        raise ValueError("Invalid totals")
    return totals


def evidence_html(measurement, request_id):
    """EX-12. A standalone fragment for a verified synthetic observation."""
    totals = aggregate_context(measurement)
    return (
        '<article><h2>Web traffic · Synthetic</h2>'
        f'<p>{totals["failures"]} failures in {totals["requests"]} requests.</p>'
        f'<p>Event window from {escape(measurement["earliest"])} up to '
        f'{escape(measurement["latest"])} (exclusive).</p>'
        + failure_chart(measurement["rows"])
        + f'<footer>Simulated MCP request <code>{escape(request_id)}</code></footer></article>'
    )
