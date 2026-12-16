from html.parser import HTMLParser
from pathlib import Path
import re


def _css_block_end(css: str, opening: int) -> int | None:
    """Find a CSS block boundary without counting braces inside quoted strings."""
    depth = 0
    quote = None
    escaped = False
    for index in range(opening, len(css)):
        char = css[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index
    return None


def _css_rules(css: str, conditions: tuple[str, ...] = ()) -> list[dict]:
    """Return CSS rules with their enclosing at-rules; comments are not rules."""
    source = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    rules = []
    cursor = 0
    while cursor < len(source):
        while cursor < len(source) and (source[cursor].isspace() or source[cursor] == ";"):
            cursor += 1
        if cursor >= len(source):
            break
        opening = None
        semicolon = False
        quote = None
        escaped = False
        for index in range(cursor, len(source)):
            char = source[index]
            if quote:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == quote:
                    quote = None
                continue
            if char in ("'", '"'):
                quote = char
            elif char == "{":
                opening = index
                break
            elif char == ";":
                cursor = index + 1
                semicolon = True
                break
        if opening is None:
            if semicolon:
                continue
            break
        prelude = source[cursor:opening].strip()
        closing = _css_block_end(source, opening)
        if closing is None:
            break
        body = source[opening + 1:closing]
        if prelude.startswith("@"):
            rules.extend(_css_rules(body, conditions + (prelude.casefold(),)))
        elif prelude:
            rules.append({
                "selectors": tuple(item.strip() for item in prelude.split(",")),
                "declarations": body,
                "conditions": conditions,
            })
        cursor = closing + 1
    return rules


def _media_query_applies_to_screen(query_list: str) -> bool:
    """Conservatively evaluate media-type alternatives for screen applicability."""
    for alternative in query_list.split(","):
        query = alternative.strip().casefold()
        if not query:
            continue
        if query.startswith("only "):
            query = query[5:].strip()
        negated = query.startswith("not ")
        if negated:
            query = query[4:].strip()
        media_type = re.split(r"\band\b|(?=\()", query, maxsplit=1)[0].strip()
        if media_type in ("", "all", "screen"):
            applies = True
        elif media_type in ("print", "speech"):
            applies = False
        else:
            applies = False
        if negated:
            applies = not applies
        if applies:
            return True
    return False


def _rule_applies_to_screen(rule: dict) -> bool:
    for condition in rule["conditions"]:
        if condition.startswith("@media"):
            query_list = condition[len("@media"):].strip()
            if not _media_query_applies_to_screen(query_list):
                return False
    return True


def _rule_selects_reduced_motion(rule: dict) -> bool:
    for condition in rule["conditions"]:
        if not condition.startswith("@media"):
            continue
        query_list = condition[len("@media"):].strip()
        for alternative in query_list.split(","):
            query = alternative.casefold()
            if (
                "prefers-reduced-motion" in query
                and "no-preference" not in query
                and re.search(r"prefers-reduced-motion\s*:\s*reduce\b", query)
                and not query.strip().startswith("not ")
            ):
                return True
    return False


def _css_declarations(block: str) -> list[tuple[str, str]]:
    """Parse declaration names exactly so --custom properties cannot impersonate CSS."""
    result = []
    for declaration in block.split(";"):
        if ":" not in declaration:
            continue
        name, value = declaration.split(":", 1)
        name = name.strip().casefold()
        value = value.strip().casefold()
        if name and not name.startswith("--") and value:
            result.append((name, value))
    return result


def _css_rule_matches(
    css: str,
    selectors: tuple[str, ...],
    properties: tuple[str, ...],
    allowed_values: tuple[str, ...] | None = None,
    required_condition: str | None = None,
    required_substring: str | None = None,
) -> bool:
    """Match an exact CSS property in a rule that can apply to the screen."""
    for rule in _css_rules(css):
        if not set(selectors).intersection(rule["selectors"]):
            continue
        if not _rule_applies_to_screen(rule):
            continue
        if required_condition == "prefers-reduced-motion: reduce" and not _rule_selects_reduced_motion(rule):
            continue
        for name, value in _css_declarations(rule["declarations"]):
            if name not in properties:
                continue
            normalized = value.replace("!important", "").strip()
            if allowed_values is not None and normalized not in allowed_values:
                continue
            if required_substring and required_substring not in normalized:
                continue
            return True
    return False


def _validate_css_rule_parser() -> None:
    """Cover media alternatives, negation, exact properties and reduced-motion values."""
    fixture = """
        /* tbody tr:hover td { background: red; } */
        @media print { tbody tr:hover td { background: red; } }
        @media screen, print { tbody tr:hover td { background: red; } }
        @media not screen { tbody tr:focus-within td { background: blue; } }
        @media screen {
            @supports (display: grid) {
                .table-wrap:focus-visible { outline: 3px solid blue; }
            }
        }
        @media (prefers-reduced-motion: no-preference) { td, th { transition: none; } }
        @media (prefers-reduced-motion: reduce) { td, th { transition: none; } }
        @media (prefers-reduced-motion: reduce) { td, th { transition-duration: .01ms!important; } }
        @media (prefers-reduced-motion: reduce) { td, th { --background: red; } }
    """
    assert _css_rule_matches(
        fixture, ("tbody tr:hover td",), ("background", "background-color")
    ), "A screen-applicable alternative must satisfy the hover rule."
    assert not _css_rule_matches(
        fixture, ("tbody tr:focus-within td",), ("background", "background-color")
    ), "A not-screen rule must not satisfy a screen requirement."
    assert _css_rule_matches(
        fixture, (".table-wrap:focus-visible",), ("outline",),
        required_substring="solid",
    ), "Nested screen keyboard-focus rules must have a visible outline."
    assert _css_rule_matches(
        fixture, ("td", "th"), ("transition",), ("none",),
        "prefers-reduced-motion: reduce",
    ), "The positive reduced-motion fixture must pass."
    assert not _css_rule_matches(
        "/* tbody tr:hover td { background: red; } */",
        ("tbody tr:hover td",), ("background", "background-color"),
    ), "Comments must not satisfy a CSS rule assertion."
    assert not _css_rule_matches(
        "@media print { tbody tr:hover td { background: red; } }",
        ("tbody tr:hover td",), ("background", "background-color"),
    ), "Print-only styles must not satisfy a screen assertion."
    assert _css_rule_matches(
        "@media not print { tbody tr:hover td { background: red; } }",
        ("tbody tr:hover td",), ("background", "background-color"),
    ), "A negated print media type must remain screen-applicable."
    negative = "@media (prefers-reduced-motion: no-preference) { td { transition: none; } }"
    assert not _css_rule_matches(
        negative, ("td",), ("transition",), ("none",),
        "prefers-reduced-motion: reduce",
    ), "No-preference must not satisfy a reduced-motion requirement."
    custom = "tbody tr:focus-within td { --background: red; }"
    assert not _css_rule_matches(
        custom, ("tbody tr:focus-within td",), ("background", "background-color")
    ), "A custom property must not impersonate a background declaration."
    assert _css_rule_matches(
        fixture, ("td", "th"), ("transition-duration",), (".01ms",),
        "prefers-reduced-motion: reduce",
    ), "The checked-in .01ms duration form must be accepted."



ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps" / "operator-console"

class ConsoleParser(HTMLParser):
    """Inspect the static operator console for unsafe embedded resources."""

    def __init__(self):
        """Initialize counters for prohibited inline resources and handlers."""
        super().__init__()
        self.inline_scripts = 0
        self.inline_styles = 0
        self.inline_handlers = []
        self.script_sources = []

    def handle_starttag(self, tag, attrs):
        """Collect inline executable resources and event-handler attributes."""
        values = dict(attrs)
        if tag == "script":
            if not values.get("src"):
                self.inline_scripts += 1
            else:
                self.script_sources.append(values["src"])
        if tag == "style":
            self.inline_styles += 1
        for name in values:
            if name.lower().startswith("on"):
                self.inline_handlers.append((tag, name))

def main():
    """Validate the operator console's static security and API contract."""
    html = (APP / "index.html").read_text(encoding="utf-8")
    js = (APP / "app.js").read_text(encoding="utf-8")
    bounded_json = (APP / "boundedJson.js").read_text(encoding="utf-8")
    css = (APP / "styles.css").read_text(encoding="utf-8")
    readme = (APP / "README.md").read_text(encoding="utf-8")
    control_plane = (ROOT / "crates" / "ujani-enterprise-policy" / "src" / "operator_control_plane.rs").read_text(encoding="utf-8")
    provider_schema = (ROOT / "schemas" / "security-provider-inventory-v1.schema.json").read_text(encoding="utf-8")
    parser = ConsoleParser()
    parser.feed(html)
    assert parser.inline_scripts == 0, "Console must not use inline scripts."
    assert parser.inline_styles == 0, "Console must not use inline style blocks."
    assert not parser.inline_handlers, f"Inline event handlers found: {parser.inline_handlers}"
    assert parser.script_sources == ["./app.js"], "Only the local application module may be loaded."
    assert "default-src 'self'" in html and "connect-src 'self'" in html, "Same-origin CSP is required."
    assert 'const API_PATH = "/api/v1/operator/overview";' in js, "Expected fixed same-origin API path."
    assert 'credentials: "same-origin"' in js and 'cache: "no-store"' in js, "Session and cache controls are required."
    assert 'method: "GET"' in js and 'redirect: "error"' in js, "The initial console must remain read-only."
    assert "innerHTML" not in js and "eval(" not in js and "new Function" not in js, "Unsafe DOM/code execution primitive found."
    assert "replaceChildren" in js and "textContent" in js, "Render API values using safe DOM text APIs."
    assert "MAX_OVERVIEW_RESPONSE_BYTES = 8 * 1024 * 1024" in js, "Overview response must have a hard byte ceiling."
    assert "new AbortController()" in js and "controller.abort(), 10_000" in js and "signal: controller.signal" in js, "Overview requests must have a finite timeout."
    assert "window.clearTimeout(requestTimeout)" in js, "Overview request timeout must always be cleared."
    assert "await readBoundedJson(response)" in js, "Overview JSON must be parsed only after bounded streaming."
    assert 'await readBoundedCatalogueJson(response, MAX_MODEL_CATALOGUE_BYTES, "model catalogue")' in js, "Model catalogue JSON must use a dedicated response budget."
    assert "controller.abort(), 5_000" in js and "window.clearTimeout(requestTimeout)" in js, "Model catalogue fetch must have a finite timeout."
    assert "export async function readBoundedJson" in bounded_json and "content-length" in bounded_json and "reader.read()" in bounded_json and "reader.cancel()" in bounded_json, "Shared JSON parser must enforce declared and observed byte limits."
    assert "data.devices.length <= 10000" in js and "data.workloads.length <= 1000" in js and "data.approvals.length <= 1000" in js, "Overview collections must match backend bounds."
    assert "counts.schedulable_devices <= counts.online_fresh_devices" in js, "Fleet counts must be internally consistent."
    assert "MAX_OVERVIEW_SNAPSHOT_AGE_MS = 5 * 60 * 1000" in js, "Fleet snapshots must have a bounded freshness window."
    assert "MAX_OVERVIEW_CLOCK_SKEW_MS = 60 * 1000" in js and "snapshotIsFresh(data.generated_at_unix_ms)" in js, "Future or stale snapshots must not appear live."
    assert "No sample data is shown" in js and "No live device inventory" in html, "Missing no-live-data fallback."
    assert 'id="demo"' in html and 'id="demo-banner"' in html, "Explicit demo controls and banner are required."
    assert 'id="demo-banner" class="demo-banner" role="status"' in html and 'id="demo-banner" class="demo-banner" role="status" hidden' in html, "Demo banner must start hidden and be announced accessibly."
    assert "function showDemoData()" in js and "function renderDemoModelInventory()" in js, "Synthetic demo rendering must be explicit and separate."
    assert "DEMO DATA · not live" in js and "DEMO DATA — synthetic examples only" in html, "Demo mode must carry an unmistakable non-live label."
    assert "DEMO · Office workstation" in js and "DEMO · GPU workstation" in js and "DEMO · Internal server" in js, "Every synthetic device must be visibly labelled."
    assert "Synthetic / unverified" in js and "not pinned" in js, "Demo model records must not imply verified or approved artifacts."
    assert "demoButton.addEventListener(\"click\", showDemoData)" in js, "Demo mode must require an explicit user action."
    clear_start = js.index("function clearOverview(")
    clear_end = js.index("\nasync function refreshOverview", clear_start)
    clear_overview = js[clear_start:clear_end]
    refresh_start = js.index("async function refreshOverview()")
    refresh_end = js.index("\nfunction refreshAfterResume", refresh_start)
    refresh_overview = js[refresh_start:refresh_end]
    assert (
        "demoBanner.hidden = true" in clear_overview
        and "demoMode = false" in clear_overview
        and "deviceRecords = [];" in clear_overview
        and "clearOverview(true);" in refresh_overview
        and refresh_overview.index("clearOverview(true);") < refresh_overview.index("fetch(API_PATH")
    ), "Leaving demo mode must clear synthetic records and stale device rows before a live request."
    demo_start = js.index("function showDemoData()")
    demo_end = js.index("function renderList", demo_start)
    demo_renderer = js[demo_start:demo_end]
    assert "fetch(" not in demo_renderer and "invoke(" not in demo_renderer, "Synthetic demo rendering must not contact a service."
    assert "Refresh live data" in html and "refreshButton.addEventListener(\"click\", refreshOverview)" in js, "Live refresh must remain a separate explicit action."
    assert "Load demo data" in readme and "synthetic devices" in readme, "Demo/live separation must be documented."
    assert "unavailable state by default" in readme, "The initial console state must not imply live fleet connectivity."
    assert ".demo-banner" in css and "[hidden]" in css, "Demo warning and hidden initial state must be styled."
    _validate_css_rule_parser()
    assert _css_rule_matches(
        css, ("tbody tr:hover td",), ("background", "background-color")
    ), "Hovered inventory rows must have a visible screen background."
    assert _css_rule_matches(
        css, ("tbody tr:focus-within td",), ("background", "background-color")
    ), "Keyboard-focused inventory rows must have a visible screen background."
    assert _css_rule_matches(
        css, (".table-wrap:focus-visible",), ("outline",),
        required_substring="solid",
    ) and 'class="table-wrap" tabindex="0" role="region"' in html, "The table region must be keyboard reachable with a visible focus outline."
    assert _css_rule_matches(
        css, ("td", "th", "*"), ("transition-duration",), (".01ms",),
        "prefers-reduced-motion: reduce",
    ), "Table transitions must be reduced under the actual reduced-motion preference."
    assert "frame-ancestors" not in html, "Frame denial must be delivered as a server response header, not a meta policy."
    assert "schedulable_devices" in js and "remaining_memory_mb" in js, "Capacity fields missing."
    assert 'id="model-inventory"' in html and 'id="model-count"' in html, "Model inventory table and count must be present."
    assert "function validModelInventory" in js and "function validEvidence" in js, "Model inventory evidence must be structurally validated."
    assert "inventory.runtimes.length <= 16" in js and "inventory.models.length <= 512" in js, "Runtime/model inventory bounds are missing."
    assert "snapshotIsFresh(inventory.generated_at_unix_ms)" in js, "Model inventory snapshots must be fresh."
    assert "rows.length < 5120" in js and "returnedModels > renderedModels" in js, "Model and hardware-only row allocation must remain bounded."
    assert "cell.colSpan = 10" in js, "Model inventory empty state must span all ten columns."
    assert "entry.inventory" in js and "inventory.schema_version === 1" in js, "Console must consume the shared v1 inventory wrapper."
    assert "device_id: entry.device_id" in js, "Console must preserve the outer tenant-scoped device identifier."
    assert "inventory.privacy" in js, "Console must reject inventory privacy flags that disclose user data."
    assert "validEvidence(model.evidence, inventory.generated_at_unix_ms)" in js and "snapshotIsFresh(observedAt)" in js, "Model evidence must expose confidence and snapshot-relative freshness."
    assert "containsLocalPath(model.display_name)" in js and "containsLocalPath(model.model_ref)" in js, "Local paths must not be rendered as model labels."
    assert "value.split(/[\\s=]+/)" in js, "Model labels must split on whitespace and assignment boundaries without splitting namespace separators."
    assert "data.model_inventory_returned_devices === (data.model_inventory || []).length" in js, "An omitted inventory must render as not reported without breaking the overview."
    assert "model.estimated_min_memory_mb <= MAX_MODEL_MEMORY_ESTIMATE_MB" in js, "Model memory estimates must match the API bounds."
    assert "model_inventory_status" in js and "model_inventory_total_models" in js, "Partial inventory responses must be explicitly summarized."
    assert "inventory.hardware.memory_available_mb" in js and "estimate fits" in js and "insufficient" in js, "Model RAM fit must be conservative and explicit."
    assert "<th>Hardware (reported)</th>" in html and "<th>RAM fit (estimate)</th>" in html, "Reported hardware and conservative RAM estimate columns are required."
    assert "renderModelInventory(data.model_inventory || [], data)" in js, "Authenticated model inventory must be rendered."
    assert 'id="security-provider-inventory"' in html and 'id="security-provider-count"' in html, "Security-provider posture table and count must be present."
    assert "function validSecurityProviderInventory" in js and "function renderSecurityProviderInventory" in js, "Security-provider evidence must be validated and rendered."
    assert "validSecurityProviderInventory(data.security_provider_inventory, data.generated_at_unix_ms, data.devices)" in js, "Provider inventory must be checked against the authenticated overview snapshot."
    assert '["current", "out_of_date", "unverified", "not_reported"]' in js, "Update freshness states must remain distinct."
    assert '["fresh", "stale", "unknown"].includes(item.evidence_freshness)' in js, "Provider evidence freshness must be explicit."
    assert "item.evidence_freshness === \"fresh\" ? item.status : item.evidence_freshness" in js, "Stale provider evidence must not be displayed as healthy."
    assert "!deviceIds.has(item.device_id)" in js, "Provider records must be bound to devices in the same authenticated overview."
    assert "item.evidence_max_age_ms > 2592000000" in js, "Provider evidence freshness must use a bounded configured age policy."
    assert "inventory.generated_at_unix_ms - item.observed_at_unix_ms > item.evidence_max_age_ms" in js, "Fresh labels must be checked against the provider's configured age policy."
    assert 'item.evidence_freshness === "stale"' in js and 'item.evidence_max_age_ms' in js, "Stale labels must be consistent with the configured evidence age."
    assert 'item.update_posture === "current"' in js and 'item.update_checked_at_unix_ms === null' in js, "Current update claims must have a fresh check timestamp; explicit fresh outdated findings may omit a separate check timestamp."
    assert "item.update_checked_at_unix_ms <= item.observed_at_unix_ms + MAX_INVENTORY_EVIDENCE_SKEW_MS" in js, "Update check timestamps must be bound to the corresponding provider observation."
    assert "new Set(item.capabilities).size !== item.capabilities.length" in js, "Duplicate capability claims must be rejected."
    assert '"out_of_date"' in js and "item.update_recommendation" in js, "Outdated provider evidence must show an explicit warning and recommendation."
    assert "No authenticated security-provider evidence is available" in js, "Missing provider evidence must never imply healthy protection."
    assert "Product identity reported" in js and "Product identity not verified" in js, "Aggregate provider health must not imply product identity."
    assert '"Checked " + formatAge(item.update_checked_at_unix_ms)' in js, "Update freshness must show the provider update-check timestamp."
    assert "item.evidence_max_age_ms > 2592000000" in js, "Provider freshness must use a bounded configured age policy."
    assert '["current", "out_of_date"].includes(item.update_posture)' in js, "Current and outdated findings must both require fresh check timestamps."
    assert "Freshness limit: " in js, "The operator must see the configured provider evidence-age policy."
    assert 'item.evidence_freshness !== "fresh" && ["current", "out_of_date"].includes(item.update_posture)' in js, "Stale evidence must never claim current or out-of-date verified updates."
    assert "Update evidence: " in js and "channel not reported" in js, "Provider update evidence age and channel must be visible."
    assert "renderSecurityProviderInventory(data.security_provider_inventory || null)" in js, "Live provider inventory must render only from the authenticated overview."
    assert "pub security_provider_inventory: Option<OperatorSecurityProviderInventoryView>" in control_plane, "Provider inventory must be part of the authenticated operator overview contract."
    assert "json_security_provider_inventory(inventory, available)" in control_plane, "Provider inventory must be serialized within the bounded overview response."
    assert "pub fn map_security_provider_evidence_page" in control_plane and "validate_evidence_page(" in control_plane, "Provider rows must come through the existing validated read-only connector page contract."
    assert "enrolled_device_id" in control_plane and 'record.data_classification != DataClassification::Internal' in control_plane, "Device identity must come from enrolled host state and restricted evidence must not be exported."
    assert "evidence_freshness" in control_plane and '"out_of_date"' in control_plane, "Backend validation must preserve evidence freshness and explicit outdated states."
    assert '"evidence_freshness": { "enum": ["fresh", "stale", "unknown"] }' in provider_schema, "Versioned schema must distinguish fresh, stale and unknown evidence."
    assert '"update_posture": { "enum": ["current", "out_of_date", "unverified", "not_reported"] }' in provider_schema, "Versioned schema must distinguish outdated, unverified and unreported updates."
    assert "function hardwareSummary" in js and "Accelerators not reported" in js, "Hardware-only inventory must expose reported CPU/RAM/storage and preserve unknown accelerators."
    assert "function runtimeEvidenceSummary" in js and "validEvidence(runtime.evidence, inventory.generated_at_unix_ms)" in js, "Runtime evidence freshness must be validated and visible."
    assert "No model metadata reported" in js and "renderedDevices" in js, "Devices without model records must remain visible in the hardware/runtime inventory."
    assert "prompts, model contents and local file paths are never displayed" in html.lower(), "Model inventory privacy boundary must be visible."
    assert "does not yet verify two distinct approvals" in html, "Self-Evolution must not overstate dual-approval enforcement."
    assert "read-only console has no activation, staging or apply workflow" in html, "Self-Evolution must remain visibly non-executable in the console."
    assert "signature verification alone is not replay protection" in html, "Self-Evolution approval replay limitation must be visible."
    assert "overflow" in css or "overflow-x" in css, "Responsive table overflow handling missing."
    control_plane = (ROOT / "crates" / "ujani-enterprise-policy" / "src" / "operator_control_plane.rs").read_text(encoding="utf-8")
    for required in (
        "pub model_inventory: Vec<OperatorModelInventoryView>",
        "fn json_model_inventory(",
        "fn valid_inventory_evidence(",
        "inventory.schema_version != 1",
        "inventory.platform.os",
        "inventory.hardware.accelerators.len() > 32",
        "inventory.privacy.as_ref()",
        "inventory.generated_at_unix_ms",
        "inventory.runtimes.len() > 16",
        "inventory.models.len() > 512",
        "total_model_rows.is_none_or",
        "MAX_TOTAL_MODEL_ROWS: usize = 100_000",
        "MAX_OVERVIEW_RESPONSE_BYTES: usize = 8 * 1024 * 1024",
        "overview_exceeds_response_budget",
        "contains_local_path(&model.display_name)",
        "inventory_devices.insert(inventory.device_id.as_str())",
    ):
        if required not in control_plane:
            raise SystemExit(f"operator API model inventory contract is missing: {required}")
    assert ".starts_with(" in control_plane and "overview_exceeds_response_budget" in control_plane, "Oversized base collections must fail before a successful audit."
    serializer = control_plane.split("impl OperatorOverview", 1)[1].split("fn json_string", 1)[0]
    assert '\\"tenant_id\\":{}' in serializer, "Serialized overview must include tenant_id required by the console."
    assert "partial_response_budget" in serializer and "model_inventory_returned_models" in serializer, "Serializer must expose explicit bounded-inventory status and counts."
    assert "MAX_OVERVIEW_RESPONSE_BYTES" in serializer, "Serializer must enforce the console response byte ceiling."
    assert 'id="task-match-target"' in html and 'id="task-match-run"' in html, "Read-only task-match controls must be present."
    assert "function validModelTaskMatchResponse" in js and "function readBoundedTaskMatchJson" in js, "Task-match responses must be bounded and schema-validated."
    assert "credentials: \"same-origin\"" in js and "redirect: \"error\"" in js, "Task-match requests must retain same-origin credentials and reject redirects."
    assert "result.evidence_confidence === \"verified\" && result.reasons.length === 0" in js, "Only verified evidence without reasons may be displayed as compatible."
    assert "No model was selected, started, installed or dispatched" in js, "Task matching must remain read-only and non-dispatching."
    assert "MODEL_TASK_MATCH_API_PATH" in js and "POST" in js, "The console must call only the versioned task-match endpoint."
    assert "task-match-controls" in css, "Task-match controls must have responsive styling."
    print("Operator console and model inventory API static security/contract checks passed.")

if __name__ == "__main__":
    main()
