require(["splunk.util", "splunkjs/mvc/simplexml/ready!"], function (splunkUtil) {
    "use strict";

    const find = (id) => document.getElementById(`companion-${id}`);
    const set = (id, value) => { find(id).textContent = value; };
    const labels = {
        get_capabilities: "Get capabilities",
        list_event_indexes: "List event indexes",
        start_index_freshness: "Start index freshness",
        get_index_freshness_status: "Get index freshness status",
        cancel_index_freshness: "Cancel index freshness",
    };
    const registrations = { registered: "Registered", missing: "Missing", mismatch: "Definition mismatch", unknown: "Unverified" };
    const stores = { readable: "Readable", not_initialized: "Not initialized", unavailable: "Unavailable" };
    const modes = { off: "Off", probe: "Probe", enabled: "Enabled", invalid: "Invalid settings" };
    const measure = (value, unit = "") => Number.isFinite(value) ? `${value}${unit}` : "Unavailable";
    const label = (options, key) => Object.hasOwn(options, key) ? options[key] : "Unavailable";

    function render(data) {
        const { app, pilot, limits, catalog, store } = data;
        set("version", `${app.version} (build ${app.build})`);
        set("tls", data.native_tls === "verified" ? "Verified" : "Check certificate settings");
        set("contract", data.schema_version);
        set("checked", data.checked_at.replace("T", " ").replace("Z", " UTC"));
        set("mode", label(modes, pilot.mode));
        set("callers", measure(pilot.caller_count));
        set("indexes", measure(pilot.index_count));
        set("runtime", measure(limits.search_seconds, " seconds"));
        set("window", measure(limits.window_seconds / 3600, " hours"));
        set("store", label(stores, store.state));
        set("retained", measure(store.retained));
        set("owner-limit", measure(limits.claims_per_caller));
        set("total-limit", measure(limits.claims_total));
        set("retention", measure(limits.retention_seconds / 86400, " days"));
        const total = catalog.tools.length;
        const registered = catalog.registered === null ? "Registration unverified" : `${catalog.registered} of ${total} registered`;
        const enabled = catalog.enabled === null ? "Enablement unverified" : `${catalog.enabled} of ${total} enabled`;
        set("catalog-summary", `${registered}. ${enabled}.`);
        const rows = catalog.tools.map((tool) => {
            const row = document.createElement("tr");
            const heading = document.createElement("th");
            heading.scope = "row";
            heading.textContent = labels[tool.name] || tool.name;
            row.append(heading);
            row.insertCell().textContent = label(registrations, tool.registration);
            row.insertCell().textContent = { true: "Enabled", false: "Disabled", null: "Unverified" }[String(tool.enabled)];
            return row;
        });
        find("tools").replaceChildren(...rows);
        find("readout").hidden = false;
        if (data.native_tls !== "verified") {
            set("status-message", "Check the local management certificate name, port and CA before enabling searches.");
        } else if (pilot.mode === "off") {
            set("status-message", "The pilot is off. Splunk rejects new Index Freshness runs.");
        } else if (pilot.mode === "probe") {
            set("status-message", "Probe mode is active. Capability and eligibility checks are available.");
        } else if (pilot.mode !== "enabled") {
            set("status-message", "Review the pilot configuration.");
        } else if (catalog.tools.some((tool) => tool.registration !== "registered" || tool.enabled !== true)
                || !pilot.caller_count || !pilot.index_count || store.state === "unavailable") {
            set("status-message", "The pilot is enabled. Review the checks below before starting searches.");
        } else {
            set("status-message", "The pilot is enabled and the operator checks passed.");
        }
    }

    async function refresh() {
        const button = find("refresh");
        if (button.disabled) return;
        button.disabled = true;
        set("status-message", "Checking companion status…");
        const abort = new AbortController();
        const timer = window.setTimeout(() => abort.abort(), 15000);
        try {
            const url = splunkUtil.make_url("/splunkd/__raw/services/discovery_companion_lab/operator/status");
            const response = await fetch(`${url}?output_mode=json`, {
                credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" }, signal: abort.signal,
            });
            if (!response.ok) throw new Error(String(response.status));
            const data = await response.json();
            if (data.schema_version !== "1") throw new Error("schema");
            render(data);
        } catch (error) {
            find("readout").hidden = true;
            set("status-message", ["401", "403"].includes(error.message)
                ? "A Splunk administrator with MCP tool administration access is required."
                : "Couldn't read companion status. Refresh to try again.");
        } finally {
            window.clearTimeout(timer);
            button.disabled = false;
        }
    }

    find("refresh").addEventListener("click", refresh);
    refresh();
});
