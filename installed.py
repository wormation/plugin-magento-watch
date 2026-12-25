"""Exercise an installed bundle using disposable PostgreSQL and stock binaries."""

import argparse
import base64
import hashlib
import io
import json
import sys
import urllib.request
import uuid
import zipfile
from pathlib import Path

from catalog import catalog, form

CLIENT = "wormation-magento-watch-public"
PUBLIC = "https://magento.watch/api/v1"
API = "magentowatch.api"
DOWNLOAD = "magentowatch.download"


def examples(kinds, connection):
    flows = []
    routes = catalog()

    def flow(name, *steps):
        nodes = [
            {
                "id": "start",
                "type": "trigger.start",
                "config": {},
                "position": {"x": 0, "y": 0},
            }
        ]
        edges = []
        for i, (op, config) in enumerate(steps, 1):
            step = f"step{i}"
            node = {"id": step, "position": {"x": i * 300, "y": 0}}
            if op.startswith("core."):
                node.update(type=op, config=config)
                if op == "core.log":
                    node["behaviorVersion"] = 3
            else:
                row = routes[op]
                kind = API if row["mime"] == "application/json" else DOWNLOAD
                node.update(
                    type=kinds[kind],
                    name=row["label"],
                    config=dict(
                        resource=row["resource"],
                        operation=op,
                        credential="rustmation:credential:0",
                        **config,
                    ),
                )
            edges.append({"from": nodes[-1]["id"], "to": step})
            nodes.append(node)
        flows.append(
            {
                "key": str(uuid.uuid5(uuid.NAMESPACE_URL, "magento-watch:" + name)),
                "name": "Magento Watch · " + name,
                "settings": {"tags": ["magento-watch"]},
                "credentials": [
                    {"type": connection, "name": "Magento Watch connection"}
                ],
                "definition": {"nodes": nodes, "edges": edges},
            }
        )

    def keep(key, operator, value):
        return "core.filter", {
            "conditions": {
                "conditions": [
                    {
                        "left": "{{ $json." + key + " }}",
                        "operator": operator,
                        "right": value,
                    }
                ]
            }
        }

    flow(
        "EOL report",
        ("getVersions", {"distribution": "magento-community"}),
        keep("isEOLVersion", "booleanIsTrue", ""),
    )
    flow(
        "Bulletin alert",
        (
            "getVersionSecurity",
            {"version": "2.4.7", "distribution": "magento-community"},
        ),
        keep("status", "stringEquals", "vulnerable"),
        (
            "core.log",
            {
                "level": "info",
                "message": "Review bulletins for {{ $json.version }}. Recommended release: {{ $json.recommendedVersion }}",
            },
        ),
    )
    flow(
        "Find and download a patch for review",
        (
            "getPatchSearch",
            {
                "distribution": "magento-community",
                "version": "2.4.7",
                "query": "checkout",
                "limit": 1,
            },
        ),
        keep("status", "stringEquals", "ok"),
        (
            "getPatchComposerBundle",
            {
                "distribution": "magento-community",
                "version": "{{ $json.version }}",
                "patchId": "{{ $json.id }}",
                "startWith": "version",
            },
        ),
    )
    return {"format": 3, "variables": {}, "flows": flows}


def install(call, api, bundle):
    plugin = api.install(call, bundle)
    (connection,) = plugin["credentialRequests"]
    kinds = {
        k.split("@")[0].removeprefix("tenantpkg.magento-watch."): k
        for k in plugin["kinds"]
    }
    digest = hashlib.sha256(
        base64.b64decode(json.loads(bundle.read_bytes())["component"])
    ).hexdigest()
    assert set(kinds) == {API, DOWNLOAD} and all(
        k.endswith(":" + digest) for k in kinds.values()
    )

    def activate(granted):
        call(
            "PluginService/SetPluginActivation",
            package="magento-watch",
            version=plugin["version"],
            installation=plugin["installation"],
            enabled=True,
            acknowledgeUnsigned=True,
            approvedTypes=[connection["id"]],
            operations=[dict(o, approved=True) for o in plugin["operations"]]
            if granted
            else [],
        )

    activate(False)
    return kinds, connection["id"], activate


def account(call, connection, url, label=CLIENT, name="Public reference"):
    saved = call(
        "CredentialService/CreateCredential",
        type=connection,
        name=name,
        fields={"origin": url, "client": label},
    )["credential"]
    assert label not in json.dumps(saved)
    return saved["id"]


def test_connection(call, credential):
    job = call("CredentialService/TestCredential", id=credential)
    result = call("CredentialService/WatchCredentialJob", jobId=job["jobId"])[-1]["job"]
    assert result["status"] == "succeeded", result.get("message", "connection failed")


def public_reads(call, api, kinds, credential):
    test_connection(call, credential)
    downloads = {}
    failed = []
    for case in json.loads(Path("cases.json").read_text()):
        cfg = dict(case["config"], credential=credential)
        op = cfg["operation"]
        if op.endswith("Search"):
            cfg = {
                "resource": cfg["resource"],
                "operation": op,
                "distribution": "magento-community",
                "version": "2.4.7",
                "query": "checkout",
                "limit": 2,
                "credential": credential,
            }
        if op == "getPatchComposerFile":
            cfg.update(tests=True)
            del cfg["ref"]
        kind = API if case["mime"] == "application/json" else DOWNLOAD
        result = api.run(call, kinds[kind], cfg, [{}])
        assert CLIENT not in json.dumps(result)
        rows = json.loads(result.get("itemsJson") or "[]")
        if result.get("status") != "succeeded" or not rows:
            print("FAILED", op, result.get("error", "empty result")[:220])
            failed.append(op)
            continue
        print("PASS", op, result.get("total"))
        if kind == DOWNLOAD:
            row = rows[0]
            binary = row["binary"]
            oid = uuid.UUID(binary["id"])
            body = bytes.fromhex(
                call.sql(
                    f"SELECT encode(data,'hex') FROM binary_chunks WHERE object_id='{oid}' ORDER BY number"
                )
            )
            assert len(body) == binary["size"] and row["contentType"] == case["mime"]
            downloads[op] = (row, body)
    assert not failed, failed
    for prefix in ["getPatchComposer", "getUpstreamFixComposer"]:
        row, diff = downloads[prefix + "File"]
        archive = zipfile.ZipFile(io.BytesIO(downloads[prefix + "Bundle"][1]))
        assert archive.read(row["id"] + "/magento/" + row["filename"]) == diff
    print("Both ZIP members match the corresponding individual diffs")


def mcp(call, token, params):
    req = urllib.request.Request(
        call.url + "/mcp",
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "lookup_plugin_choices", "arguments": params},
            }
        ).encode(),
        {
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-06-18",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        body = r.read().decode()
    if not body.startswith("{"):
        body = next(
            line[5:]
            for line in body.splitlines()
            if line.startswith("data:") and ('"result"' in line or '"error"' in line)
        )
    assert CLIENT not in body
    response = json.loads(body)
    if "error" in response:
        return {"isError": True, "error": response["error"]}
    return response["result"]


def pickers(call, kinds, credential, flow, token):
    parents = {
        "version": "2.4.7-p5",
        "distribution": "magento-community",
        "lookupVersion": "2.4.7",
        "lookupDistribution": "magento-community",
        "detailVersion": "2.4.7-p5",
        "detailDistribution": "magento-community",
        "patchId": "AC-10698",
        "fixId": "magento2-40884",
        "communityVersion": "2.4.7-p5",
        "commerceVersion": "2.4.7-p5",
    }
    for kind in kinds:
        routes = form(kind == DOWNLOAD, catalog())["lookups"]
        for key, d in routes.items():
            import re

            keys = set(re.findall(r"{(\w+)}", d["path"]))
            keys.update(v["field"] for v in d.get("query", {}).values() if "field" in v)
            parents["knownId"] = parents[
                "fixId" if "upstream" in d["path"] else "patchId"
            ]
            parents["distribution"] = (
                "magento-commerce" if key == "commercePackage" else "magento-community"
            )
            args = {
                "kind": kinds[kind],
                "field": key,
                "parents": {k: parents[k] for k in keys},
                "search": "checkout" if "search" in d else "",
            }
            page = call(
                "PluginService/LookupPluginChoices",
                credentialId=credential,
                flowId=flow,
                **args,
            )
            assert page.get("choices") and CLIENT not in json.dumps(page), key
            print("PASS lookup", kind, key, len(page["choices"]))
            if key == "bulletinId":
                result = mcp(
                    call, token, dict(credential_id=credential, flow_id=flow, **args)
                )
                assert result["structuredContent"]["choices"] == page["choices"]


def check(call, api, forms, args):
    kinds, connection, activate = install(call, api, args.bundle)
    bundle = examples(kinds, connection)
    flows = call("VersionService/ImportBundle", bundleJson=json.dumps(bundle))[
        "flowIds"
    ]
    assert len(flows) == 3
    if args.export:
        Path("examples.json").write_text(
            json.dumps(bundle, indent=2, ensure_ascii=False) + "\n"
        )
    token = call(
        "AuthService/IssueApiToken",
        name="Plugin test",
        scopes=["flows:read", "flows:write", "credentials:read"],
    )["token"]
    for kind in kinds.values():
        desc = forms.describe(call, token, kind)
        assert desc["credentials"][0]["types"] == [
            connection
        ] and "lookupParents" in json.dumps(desc)
    credential = account(call, connection, PUBLIC + "/")

    def denied():
        try:
            call(
                "PluginService/LookupPluginChoices",
                kind=kinds[API],
                credentialId=credential,
                flowId=flows[0],
                field="patchId",
                parents={
                    "detailVersion": "2.4.7",
                    "detailDistribution": "magento-community",
                },
            )
        except RuntimeError as err:
            assert "approval" in str(err).lower(), err
            return
        raise AssertionError("missing lookup approval")

    denied()
    activate(True)
    readonly = call(
        "AuthService/IssueApiToken",
        name="Discovery only",
        scopes=["flows:read", "credentials:read"],
    )["token"]
    refused = mcp(
        call,
        readonly,
        {
            "kind": kinds[API],
            "field": "bulletinId",
            "credential_id": credential,
            "flow_id": flows[0],
            "parents": {
                "lookupDistribution": "magento-community",
                "lookupVersion": "2.4.7",
            },
        },
    )
    assert refused.get("isError"), "lookup must require flows:write"
    for flow_id in flows:
        flow = call("FlowService/GetFlow", id=flow_id)["flow"]
        for node in flow["nodes"]:
            if node["type"] in kinds.values():
                node["configJson"] = json.dumps(
                    dict(json.loads(node["configJson"]), credential=credential)
                )
        saved = call(
            "FlowService/SaveFlow", flow=flow, expectedDraftVersion=flow["draftVersion"]
        )["flow"]
        assert (
            saved["nodes"] == call("FlowService/GetFlow", id=flow_id)["flow"]["nodes"]
        )
    assert (
        call.sql("SELECT count(*) FROM credential_jobs WHERE kind='plugin_choices'")
        == "0"
    )
    print("Discovery, three imports and save/reopen passed")
    if args.public:
        public_reads(call, api, kinds, credential)
        pickers(call, kinds, credential, flows[0], token)
        for flow_id in flows:
            flow = call("FlowService/GetFlow", id=flow_id)["flow"]
            run = call(
                "RunService/StartRun", flowId=flow_id, draft=flow, inputJson="[{}]"
            )["runId"]
            call("RunService/WatchRun", runId=run)
            assert (
                call("RunService/GetRun", runId=run)["state"]["run"]["status"]
                == "succeeded"
            ), flow["name"]
            print("PASS", flow["name"])
    if args.ui:
        from inspectors import inspect

        inspect(call, flows[0], args.ui.resolve())
    activate(False)
    denied()
    print("Revocation passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--host", type=Path, default=Path("../../wormation"))
    parser.add_argument(
        "--public", action="store_true", help="Allow public GETs to magento.watch"
    )
    parser.add_argument(
        "--ui", type=Path, help="Built Admin UI assets for a public picker check"
    )
    parser.add_argument(
        "--export", action="store_true", help="Write examples pinned to this bundle"
    )
    args = parser.parse_args()
    sys.path.insert(0, str(args.host.resolve() / "crates/plugin-host/fixtures"))
    import forms
    import integration

    with integration.tenant(
        None, worker_binary=integration.ROOT / "target/debug/wormation-worker"
    ) as call:
        check(call, integration, forms, args)
