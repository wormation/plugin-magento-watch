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


def lookups(download):
    def route(path, items="/data", value="/id", **extra):
        return dict(
            publicHost="magento.watch",
            path="/api/v1/" + path,
            items=items,
            value=value,
            label=[value],
            **extra,
        )

    def versions(field):
        return route("{" + field + "}/versions", value="/version", mapValues=True)

    def records(path):
        source = (
            route("{distribution}/versions/{version}/" + path, "/data/hits")
            if download
            else route(
                path, mapValues=True, bodyMiB=2 if path == "security-bulletins" else 10
            )
        )
        return dict(source, label=["/title", "/id"], detail="/id")

    common = {
        "version": versions("distribution"),
        "patchId": records("patches"),
        "fixId": records("upstream-fixes"),
    }
    if not download:
        return dict(
            common,
            detailVersion=versions("detailDistribution"),
            bulletinId=records("security-bulletins"),
        )
    return dict(
        common,
        patchPackage=route(
            "patches/{patchId}",
            "/data/install/composer/packages",
            "",
            query={k: {"field": k} for k in ("distribution", "version")},
        ),
        fixPackage=route("upstream-fixes/{fixId}", "/data/files", "/package"),
    )


def form(download, routes):
    rows = {
        k: v for k, v in routes.items() if (v["shape"] in ("zip", "diff")) == download
    }
    resources = list(dict.fromkeys(r["resource"] for r in rows.values()))
    fields = []

    def field(name, label, ops=None, *, when=None, choices=None, help="", **extra):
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
            "version",
            "Version",
            rows,
            required=True,
            placeholder="2.4.7-p5",
            help="Enter an exact release or map {{ $json.version }} from a search result.",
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
        field(
            "bulletinId",
            "Bulletin ID",
            ["getSecurityBulletin"],
            required=True,
            placeholder="APSB24-40",
            help="Enter a bulletin ID or map {{ $json.id }} from Security bulletin → List.",
        )
    for key, op, label in [
        ("patch", "getPatch", "Patch ID"),
        ("fix", "getUpstreamFix", "Upstream fix ID"),
    ]:
        field(
            key + "Id",
            label,
            select(resource=[key]) if download else [op],
            required=True,
            placeholder="AC-10698" if key == "patch" else "magento2-40884",
            help="Enter an ID or map {{ $json.id }} from a Magento Watch search result.",
        )
    if download:
        diffs = select(shape=["diff"])
        field(
            "fileMode",
            "Choose file by",
            diffs,
            choices={"package": "Composer package", "file": "Vendor and filename"},
            default="package",
        )
        for prefix, operation, package in [
            ("patch", "getPatchComposerFile", "magento/module-google-gtag"),
            ("fix", "getUpstreamFixComposerFile", "magento/module-catalog"),
        ]:
            field(
                prefix + "Package",
                "Composer package",
                [operation],
                required=True,
                when={"fileMode": ["package"]},
                placeholder=package,
                help="See install.composer.packages in Get patch with a distribution and version."
                if prefix == "patch"
                else "See files in Get upstream fix for the affected packages.",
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
        lookups=lookups(download),
        **({"downloadEnvelope": True} if download else {"httpBodyMiB": 10}),
    )
    assert len(json.dumps(result).encode()) <= 32768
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
