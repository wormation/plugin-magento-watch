"""Exercise an installed bundle using disposable PostgreSQL and stock binaries."""

import argparse
import base64
import hashlib
import io
import json
import sys
import uuid
import zipfile
from pathlib import Path

from catalog import catalog

API = "magentowatch.api"
DOWNLOAD = "magentowatch.download"


def examples(kinds):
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
                "credentials": [],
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
            },
        ),
    )
    return {"format": 3, "variables": {}, "flows": flows}


def install(call, api, bundle):
    plugin = api.install(call, bundle)
    assert not plugin.get("credentialRequests")
    assert plugin["requestedHosts"] == ["magento.watch"]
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
            hosts=["magento.watch"],
            operations=[dict(o, approved=True) for o in plugin["operations"]]
            if granted
            else [],
        )

    activate(True)
    return kinds, activate


def public_reads(call, api, kinds):
    downloads = {}
    failed = []
    for case in json.loads(Path("cases.json").read_text()):
        cfg = case["config"]
        op = cfg["operation"]
        if op.endswith("Search"):
            cfg = {
                "resource": cfg["resource"],
                "operation": op,
                "distribution": "magento-community",
                "version": "2.4.7",
                "query": "checkout",
                "limit": 2,
            }
        if op == "getPatchComposerFile":
            cfg.update(tests=True)
            del cfg["ref"]
        kind = API if case["mime"] == "application/json" else DOWNLOAD
        result = api.run(call, kinds[kind], cfg, [{}])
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


def check(call, api, forms, args):
    kinds, _ = install(call, api, args.bundle)
    bundle = examples(kinds)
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
        scopes=["flows:read"],
    )["token"]
    for kind in kinds.values():
        desc = forms.describe(call, token, kind)
        assert not desc.get("credentials") and "lookupParents" not in json.dumps(desc)
    for flow_id in flows:
        flow = call("FlowService/GetFlow", id=flow_id)["flow"]
        for node in flow["nodes"]:
            if node["type"] in kinds.values():
                assert "credential" not in json.loads(node["configJson"])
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
        public_reads(call, api, kinds)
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--host", type=Path, default=Path("../../wormation"))
    parser.add_argument(
        "--public", action="store_true", help="Allow public GETs to magento.watch"
    )
    parser.add_argument(
        "--ui", type=Path, help="Built Admin UI assets for inspector checks"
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
