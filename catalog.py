"""Compile the reviewed API snapshot and both inspector forms. No network access."""

import hashlib
import json
import sys
from pathlib import Path

SCHEMA_SHA = "6394d0c6a9081c14b3b516627ab35068f9341f3322fc9d0f34c8f0e3e15e9ae5"
RESOURCES = {
    "version": ("Version", "PHP", "EOL"),
    "bulletin": ("Security bulletin", "CVE", "APSB"),
    "patch": ("Quality patch", "QPT", "Composer"),
    "fix": ("Upstream fix", "PR", "Composer"),
    "service": ("Service", "Health"),
}
LABELS = {
    "getLatestVersion": ("version", "Get latest"),
    "getVersions": ("version", "List all"),
    "getSupportedVersions": ("version", "List supported"),
    "getSecureVersions": ("version", "List receiving security updates"),
    "getVersion": ("version", "Get release and requirements"),
    "getVersionSecurity": ("version", "Get security report"),
    "getSecurityBulletins": ("bulletin", "List"),
    "getSecurityBulletin": ("bulletin", "Get bulletin"),
    "getVersionPatches": ("patch", "List for version"),
    "getPatchSearch": ("patch", "Search"),
    "getPatch": ("patch", "Get patch"),
    "getPatches": ("patch", "List full catalog"),
    "getVersionUpstreamFixes": ("fix", "List for version"),
    "getUpstreamFixSearch": ("fix", "Search"),
    "getUpstreamFix": ("fix", "Get upstream fix"),
    "getUpstreamFixes": ("fix", "List full catalog"),
    "getHealth": ("service", "Check health"),
    "getPatchComposerBundle": ("patch", "Download Composer ZIP"),
    "getPatchComposerFile": ("patch", "Download package diff"),
    "getUpstreamFixComposerBundle": ("fix", "Download Composer ZIP"),
    "getUpstreamFixComposerFile": ("fix", "Download package diff"),
}
SHAPES = {
    "Health": "health",
    "VersionsResponse": "versions",
    "SecurityBulletinsResponse": "records",
    "UpstreamFixesResponse": "catalog",
    "PatchesResponse": "catalog",
    "PatchSearchResponse": "hits",
    "UpstreamFixSearchResponse": "hits",
    "VersionSecurityResponse": "security",
    "VersionResponse": "version",
    "SecurityBulletinResponse": "record",
    "PatchResponse": "record",
    "UpstreamFixResponse": "record",
    "application/zip": "zip",
    "text/x-diff": "diff",
}
DIST = {
    "magento-community": "Magento Open Source",
    "magento-commerce": "Adobe Commerce",
    "mage-os": "Mage-OS",
}
COMPOSER = dict(list(DIST.items())[:2])


def catalog():
    raw = Path("openapi.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != SCHEMA_SHA:
        raise ValueError("Review schema changes before updating the snapshot pin")
    routes = {}
    for path, methods in json.loads(raw)["paths"].items():
        assert path.startswith("/api/v1/") and list(methods) == ["get"]
        row = methods["get"]
        op = row["operationId"]
        resource, label = LABELS[op]
        assert op not in routes
        ((mime, content),) = row["responses"]["200"]["content"].items()
        shape = SHAPES[
            content["schema"].get("$ref", mime).split("/")[-1]
            if mime == "application/json"
            else mime
        ]
        params = row.get("parameters", [])
        routes[op] = {
            "resource": resource,
            "label": label,
            "path": path[len("/api/v1") :],
            "query": [p["name"] for p in params if p["in"] == "query"],
            "required": [p["name"] for p in params if p["required"]],
            "mime": mime,
            "shape": shape,
        }
    assert routes.keys() == LABELS.keys()
    return {op: routes[op] for op in LABELS}


def options(values):
    return [{"value": k, "label": v} for k, v in values.items()]


def form(download, routes):
    rows = {
        k: v for k, v in routes.items() if (v["shape"] in ("zip", "diff")) == download
    }
    resources = list(dict.fromkeys(r["resource"] for r in rows.values()))
    fields, lookups = [], {}

    def field(
        name, label, ops=None, *, when=None, choices=None, help="", lookup=None, **extra
    ):
        f = dict(name=name, label=label, **extra)
        if choices:
            f.update(type="select", options=options(choices), runtimeExpression=False)
        elif "type" not in f:
            f.update(type="string", expression=True)
        if help:
            f["description"] = help
        if ops is not None:
            assert ops and set(ops) <= rows.keys()
            f["showIf"] = {"operation": list(ops), **(when or {})}
        if lookup:
            lookups[name] = lookup
        fields.append(f)
        return f

    def checkbox(name, label, ops, help, default=False):
        field(
            name,
            label,
            ops,
            type="boolean",
            widget="checkbox",
            runtimeExpression=False,
            help=help,
            default=default,
        )

    def select(**conditions):
        return [
            k
            for k, v in rows.items()
            if all(v[n] in vals for n, vals in conditions.items())
        ]

    resource = field(
        "resource",
        "Resource",
        choices={k: RESOURCES[k][0] for k in resources},
        searchable=True,
        default=resources[0],
        required=True,
    )
    for item in resource["options"]:
        item["aliases"] = RESOURCES[item["value"]][1:]
    actions = field(
        "operation",
        "Operation",
        choices={k: v["label"] for k, v in rows.items()},
        searchable=True,
        dependsOn="resource",
        default=next(iter(rows)),
        required=True,
        help="Download for review only. Use at most 16 files per run."
        if download
        else "Full catalogs are large. Prefer a version or search. API: https://magento.watch/api",
    )
    for item in actions["options"]:
        key = rows[item["value"]]["resource"]
        item.update(parents=[key], aliases=RESOURCES[key][1:])

    if download:
        field(
            "distribution",
            "Distribution",
            choices=COMPOSER,
            default="magento-community",
            required=True,
        )
        field(
            "startWith",
            "Find by",
            choices={"version": "Start with version", "id": "Start with ID"},
            default="version",
        )
        field(
            "knownId",
            "Known patch or fix ID",
            rows,
            when={"startWith": ["id"]},
            required=True,
            placeholder="AC-10698 or magento2-40884",
        )
        field(
            "version",
            "Version",
            rows,
            when={"startWith": ["version"]},
            required=True,
            placeholder="2.4.7-p5",
        )
    else:
        dist_ops = [k for k, v in rows.items() if "distribution" in v["required"]]
        field(
            "distribution",
            "Distribution",
            dist_ops,
            choices=DIST,
            default="magento-community",
            required=True,
            help="Receiving security updates describes lifecycle support. Check the security report for open bulletins.",
        )
        field(
            "version",
            "Version",
            [k for k, v in rows.items() if "version" in v["required"]],
            placeholder="2.4.7-p5",
            required=True,
            help="Include the patch suffix, or map version from a previous step.",
        )
        field(
            "detailDistribution",
            "Distribution (optional)",
            ["getPatch"],
            choices={"": "ID only", **COMPOSER},
            default="",
            help="Choose a distribution and version for installation details.",
        )
        field(
            "detailVersion", "Version (optional)", ["getPatch"], placeholder="2.4.7-p5"
        )
        context = ["getSecurityBulletin", "getUpstreamFix"]
        field(
            "lookupDistribution",
            "Find by distribution (optional)",
            context,
            choices={"": "Enter ID directly", **DIST},
            default="",
            help="Only used to look up IDs by release.",
        )
        field(
            "lookupVersion",
            "Lookup version (optional)",
            context,
            placeholder="2.4.7",
            help="Find affected bulletins or upstream fixes for this release. Leave blank to enter an ID directly.",
        )
        field(
            "bulletinId",
            "Bulletin ID",
            ["getSecurityBulletin"],
            required=True,
            placeholder="APSB24-40",
            lookup={
                "path": "/{lookupDistribution}/versions/{lookupVersion}/security",
                "items": "/data/vulnerableTo",
                "label": ["/id"],
                "value": "/id",
                "detail": "/severity",
            },
        )
    for key, path, op, label, prefix in [
        ("patch", "/patches", "getPatch", "Patch ID", "detail"),
        ("fix", "/upstream-fixes", "getUpstreamFix", "Upstream fix ID", "lookup"),
    ]:
        parents = (
            ("distribution", "version")
            if download
            else (prefix + "Distribution", prefix + "Version")
        )
        field(
            key + "Id",
            label,
            select(resource=[key]) if download else [op],
            when={"startWith": ["version"]} if download else {},
            required=True,
            placeholder="AC-10698" if key == "patch" else "magento2-40884",
            help="Enter an ID or use the distribution and version above to search by title.",
            lookup={
                "path": path + "/search",
                "items": "/data/hits",
                "query": {
                    "distribution": {"field": parents[0]},
                    "version": {"field": parents[1]},
                    "limit": {"value": "25"},
                },
                "search": "query",
                "label": ["/title", "/id"],
                "detail": "/id",
                "value": "/id",
            },
        )
    if download:
        versions = [
            ("community", "magento-community"),
            ("commerce", "magento-commerce"),
        ]
        for prefix, dist in versions + [("fix", None)]:
            path, pointer = (
                ("/patches/{knownId}", "/data/applicableVersions/" + dist)
                if dist
                else ("/upstream-fixes/{knownId}", "/data/affectedVersions")
            )
            field(
                prefix + "Version",
                "Compatible version",
                select(resource=["patch" if dist else "fix"]),
                when={
                    "startWith": ["id"],
                    **({"distribution": [dist]} if dist else {}),
                },
                required=True,
                lookup={"path": path, "items": pointer, "label": [""], "value": ""},
            )
        diffs = select(shape=["diff"])
        field(
            "fileMode",
            "Choose file by",
            diffs,
            choices={"package": "Composer package", "file": "Vendor and filename"},
            default="package",
        )
        for prefix, dist in [("patch", None), *versions]:
            version = prefix + "Version" if dist else "version"
            field(
                prefix + "Package",
                "Composer package",
                ["getPatchComposerFile"],
                required=True,
                when={
                    "startWith": ["id" if dist else "version"],
                    "fileMode": ["package"],
                    **({"distribution": [dist]} if dist else {}),
                },
                placeholder="magento/module-google-gtag",
                lookup={
                    "path": "/patches/{knownId}" if dist else "/patches/{patchId}",
                    "query": {
                        "distribution": {"field": "distribution"},
                        "version": {"field": version},
                    },
                    "items": "/data/install/composer/packages",
                    "label": [""],
                    "value": "",
                },
            )
        for name, mode, parent in [
            ("fixPackage", "version", "fixId"),
            ("knownFixPackage", "id", "knownId"),
        ]:
            field(
                name,
                "Composer package",
                ["getUpstreamFixComposerFile"],
                required=True,
                when={"startWith": [mode], "fileMode": ["package"]},
                placeholder="magento/module-catalog",
                lookup={
                    "path": "/upstream-fixes/{" + parent + "}",
                    "items": "/data/files",
                    "label": ["/package"],
                    "value": "/package",
                },
            )
        for name, label, sample in [
            ("vendor", "Vendor", "magento"),
            ("file", "Filename", "module-catalog.patch"),
        ]:
            field(
                name,
                label,
                diffs,
                when={"fileMode": ["file"]},
                required=True,
                placeholder=sample,
            )
        checkbox(
            "tests",
            "Include tests",
            select(resource=["patch"]),
            "Include test files in the patch.",
            True,
        )
        checkbox(
            "includeUnmatched",
            "Allow unmatched release",
            select(resource=["fix"]),
            "An unmatched fix may fail to apply. Review the diff before using it.",
        )
        field(
            "ref",
            "Commit prefix (optional)",
            help="First 12 characters of the QPT commit or PR head commit for immutable caching.",
        )
    else:
        field(
            "severity",
            "Severity",
            ["getSecurityBulletins"],
            choices={
                "": "All",
                "critical": "Critical",
                "important": "Important",
                "moderate": "Moderate",
            },
            default="",
        )
        field(
            "since",
            "Published on or after",
            ["getSecurityBulletins"],
            placeholder="YYYY-MM-DD",
        )
        search = ["getPatchSearch", "getUpstreamFixSearch"]
        field(
            "query",
            "Search text",
            search,
            placeholder="checkout",
            help="Text, modules and categories rank results. Leave all three blank for list mode.",
        )
        field(
            "modules",
            "Modules",
            search,
            placeholder="magento/module-quote, magento/module-tax",
            help="Comma-separated component names.",
        )
        field(
            "categories",
            "Categories",
            search,
            placeholder="Checkout, Cart",
            help="Comma-separated category names.",
        )
        field(
            "fixedIn", "Fixed in version", ["getUpstreamFixSearch"], placeholder="2.4.9"
        )
        checkbox(
            "includeInapplicable",
            "Include inapplicable patches",
            ["getPatchSearch"],
            "Check applicable before downloading.",
        )
        checkbox(
            "includeExcluded",
            "Include excluded fixes",
            ["getUpstreamFixSearch"],
            "Review the exclusion reason before using a fix.",
        )
        field(
            "limit",
            "Ranked result limit",
            search,
            type="number",
            min=1,
            max=50,
            expression=True,
            help="1–50. The service can return more in list mode.",
        )
        checkbox(
            "useRawData",
            "Raw data (full response)",
            rows,
            "Return one item with status, safe headers and the full response body per input.",
        )
    result = dict(
        fields=fields,
        lookups=lookups,
        **({"downloadEnvelope": True} if download else {"httpBodyMiB": 10}),
    )
    assert len(lookups) <= 16 and len(json.dumps(result).encode()) <= 32768
    return result


if __name__ == "__main__":
    routes = catalog()
    out = Path(sys.argv[1])
    for name, data in [
        ("routes", routes),
        ("api", form(False, routes)),
        ("download", form(True, routes)),
    ]:
        (out / (name + ".json")).write_text(json.dumps(data, separators=(",", ":")))
