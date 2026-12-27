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

    def activate(granted, *, choices=True, host=True, omit=None):
        call(
            "PluginService/SetPluginActivation",
            package="magento-watch",
            version=plugin["version"],
            installation=plugin["installation"],
            enabled=True,
            acknowledgeUnsigned=True,
            hosts=["magento.watch"] if host else [],
            operations=[
                dict(o, approved=True)
                for o in plugin["operations"]
                if choices or not o["operation"].startswith("choices:")
                if (o["kind"], o["operation"]) != omit
            ]
            if granted
            else [],
        )

    activate(True)
    return kinds, activate


def public_choices(call, kinds, flow, activate):
    dist = {"distribution": "magento-community"}
    patch = dict(dist, version="2.4.7-p5")
    fix = dict(dist, version="2.4.7")
    lookup = "PluginService/LookupPluginChoices"
    base = {
        "flowId": flow,
        "kind": kinds[API],
        "field": "patchId",
        "search": "AC-10698",
    }

    def deny(*, message="approval", **options):
        try:
            call(lookup, **{**base, **options})
        except RuntimeError as err:
            assert message in str(err), err
        else:
            raise AssertionError("unexpected public lookup success")

    activate(True, host=False)
    deny()
    activate(True, omit=(kinds[API], "choices:patchId"))
    deny()
    activate(True)
    epoch = "SET wormation.behavior_epoch='1'; SET wormation.plugin_protocol='0.3.0'; "
    call.sql(
        epoch
        + """INSERT INTO worker_registrations
           (instance_id,worker_id,version,build_commit,last_seen_at,credential_key_id,
            queue_backend,execution_store,pause_supported,outstanding_claims,node_capabilities)
           SELECT gen_random_uuid(),'watch-older','0.70.0',build_commit,now(),credential_key_id,
                  queue_backend,execution_store,pause_supported,0,
                  array_remove(node_capabilities,'host:plugin-public-choices-v1')
           FROM worker_registrations WHERE NOT stopped LIMIT 1"""
    )
    try:
        deny(message="Upgrade")
    finally:
        call.sql(
            epoch + "DELETE FROM worker_registrations WHERE worker_id='watch-older'"
        )
    deny(credentialId=str(uuid.uuid4()))
    deny(continuation=str(uuid.uuid4()))
    deny(
        message="literal",
        kind=kinds[DOWNLOAD],
        parents=dict(dist, version="{{ $json.version }}"),
    )
    deny(message="literal", kind=kinds[DOWNLOAD], parents=dict(dist, version=".."))
    selected = {}
    for kind, field, parents, value in [
        (API, "version", dist, "2.4.9"),
        (API, "detailVersion", {"detailDistribution": "magento-community"}, "2.4.7-p5"),
        (API, "bulletinId", {}, "APSB24-40"),
        (API, "patchId", {}, "AC-15054"),
        (API, "fixId", {}, "magento2-41033"),
        (DOWNLOAD, "version", dist, "2.4.7-p5"),
        (DOWNLOAD, "patchId", patch, "AC-10698"),
        (DOWNLOAD, "fixId", fix, "magento2-40884"),
        (
            DOWNLOAD,
            "patchPackage",
            dict(patch, patchId="AC-10698"),
            "magento/module-google-gtag",
        ),
        (DOWNLOAD, "fixPackage", {"fixId": "magento2-40884"}, "magento/module-catalog"),
    ]:
        page = call(
            lookup,
            flowId=flow,
            kind=kinds[kind],
            field=field,
            parents=parents,
            search=value,
        )
        values = [c["value"] for c in page.get("choices", [])]
        assert value in values and len(set(values)) == len(values), (field, page)
        selected[kind, field] = next(v for v in values if v == value)
        print("PASS", kind, field, value)
    issued = call(
        "AuthService/IssueApiToken",
        name="Public picker",
        scopes=["flows:write", "credentials:read"],
    )
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "lookup_plugin_choices",
            "arguments": {
                "kind": kinds[API],
                "flow_id": flow,
                "field": "patchId",
                "search": "AC-10698",
            },
        },
    }
    request = urllib.request.Request(
        call.url + "/mcp",
        json.dumps(body).encode(),
        {
            "Authorization": "Bearer " + issued["token"],
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-06-18",
        },
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        text = response.read().decode()
    if not text.startswith("{"):
        text = next(
            line[5:]
            for line in text.splitlines()
            if line.startswith("data:") and "result" in line
        )
    result = json.loads(text)["result"]["structuredContent"]
    assert any(row["value"] == "AC-10698" for row in result["choices"])
    print("PASS explicit MCP lookup without credential")
    # Check completed jobs as well as new admissions. Grants are per kind.
    completed = "SELECT count(*) FROM authorized_plugin_choices WHERE status='succeeded' AND declaration ? 'publicHost'"
    assert call.sql(completed) == "11"
    call("AuthService/RevokeApiToken", id=issued["metadata"]["id"])
    assert call.sql(completed) == "10"
    activate(True, omit=(kinds[API], "choices:patchId"))
    assert call.sql(completed) == "9"
    assert call.sql(completed + " AND choice_operation='choices:patchId'") == "1"
    activate(True, host=False)
    assert call.sql(completed) == "0"
    activate(True, choices=False)
    assert call.sql(completed) == "0"
    print("PASS mixed fleet, host, per-kind grant and MCP token revocation")
    return selected


def public_reads(call, api, kinds, selected):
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
        if (
            op in ("getSecurityBulletin", "getPatch", "getUpstreamFix", "getVersion")
            or kind == DOWNLOAD
        ):
            for field in cfg:
                if (kind, field) in selected:
                    # Preserve the version used to fetch the upstream fix list.
                    if field == "version" and "UpstreamFix" in op:
                        continue
                    if op == "getPatch" and field == "patchId":
                        # The unfiltered last patch may not apply to this version.
                        cfg[field] = selected[DOWNLOAD, "patchId"]
                    else:
                        cfg[field] = selected[kind, field]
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
    result = api.run(
        call,
        kinds[API],
        {
            "resource": "patch",
            "operation": "getPatch",
            "patchId": selected[API, "patchId"],
        },
        [{}],
    )
    assert result["status"] == "succeeded"
    assert json.loads(result["itemsJson"])[0]["id"] == selected[API, "patchId"]
    for cfg in [
        {
            "resource": "bulletin",
            "operation": "getSecurityBulletin",
            "bulletinId": "APSB00-00",
        },
        {"resource": "version", "operation": "getVersion", "version": "9.9.9"},
    ]:
        result = api.run(call, kinds[API], cfg, [{}])
        assert result["status"] == "failed" and "HTTP 404" in result["error"]
    print("PASS missing bulletin and release, manual execution without lookup grants")


def prepare_upgrade(call, api, previous):
    assert hashlib.sha256(previous.read_bytes()).hexdigest() == (
        "f2b092335cb85ebced4dc2f95f8109e3091622b7ab068bc7d1db04ec4c7b3cdd"
    )
    old, _ = install(call, api, previous)
    bundle = examples(old)
    detail, _, mapped = bundle["flows"]
    detail["definition"]["nodes"] = detail["definition"]["nodes"][:2]
    detail["definition"]["edges"] = detail["definition"]["edges"][:1]
    detail["definition"]["nodes"][1]["config"] = {
        "resource": "patch",
        "operation": "getPatch",
        "patchId": "AC-10698",
    }
    bundle["flows"] = [detail, mapped]
    bundle["format"] = 1  # Neither fixture includes the versioned Log node.
    for spec in bundle["flows"]:
        spec["key"] = str(uuid.uuid4())
        spec["name"] += " (upgrade fixture)"
    ids = call("VersionService/ImportBundle", bundleJson=json.dumps(bundle))["flowIds"]

    def execute(flow, *, published=False):
        run = call(
            "RunService/StartRun",
            flowId=flow["id"],
            inputJson="[{}]",
            **({} if published else {"draft": flow}),
        )["runId"]
        call("RunService/WatchRun", runId=run)
        output = call(
            "RunService/GetNodeData",
            runId=run,
            nodeId=flow["edges"][-1]["to"],
            side="DATA_SIDE_OUTPUT",
        )
        assert output["status"] == "succeeded", output.get("error")
        (row,) = json.loads(output["itemsJson"])
        if "binary" in row:
            oid = uuid.UUID(row["binary"].pop("id"))
            assert call.sql(
                f"SELECT size FROM binary_objects WHERE id='{oid}' AND run_id='{uuid.UUID(run)}'"
            ) == str(row["binary"]["size"])
            row["binary"]["sha256"] = call.sql(
                f"SELECT encode(sha256(string_agg(data,''::bytea ORDER BY number)),'hex') "
                f"FROM binary_chunks WHERE object_id='{oid}'"
            )
        return row

    saved = []
    for fid in ids:
        flow = call("FlowService/GetFlow", id=fid)["flow"]
        call(
            "VersionService/PublishFlow",
            flowId=fid,
            expectedDraftVersion=flow["draftVersion"],
            expectedPublishedVersion=flow.get("publishedVersion", "0"),
        )
        flow = call("FlowService/GetFlow", id=fid)["flow"]
        saved.append((flow, execute(flow)))

    def upgrade(kinds):
        replacements = {old[key]: kinds[key] for key in old}
        for flow, original in saved:
            assert execute(flow) == original
            nodes = {n["id"]: n for n in flow["nodes"] if n["type"] in replacements}
            selection = [
                {
                    "nodeId": n["id"],
                    "source": n["type"],
                    "target": replacements[n["type"]],
                    "configJson": n["configJson"],
                }
                for n in nodes.values()
            ]
            review = call(
                "FlowService/ReviewPluginUpgrade", flow=flow, selection=selection
            )
            assert len(review.get("patch", [])) == len(nodes), review.get("diagnostics")
            for change in review["patch"]:
                node = nodes[change["nodeId"]]
                assert replacements[node["type"]] == change["target"]
                assert json.loads(node["configJson"]) == json.loads(
                    change["configJson"]
                )
                node.update(type=change["target"], configJson=change["configJson"])
            updated = call(
                "FlowService/SaveFlow",
                flow=flow,
                expectedDraftVersion=flow["draftVersion"],
            )["flow"]
            assert updated["publishedVersion"] == flow["publishedVersion"]
            assert execute(updated) == original
            assert execute(updated, published=True) == original
            restored = call(
                "VersionService/RestoreVersion",
                flowId=flow["id"],
                version=flow["draftVersion"],
                expectedDraftVersion=updated["draftVersion"],
            )["flow"]
            assert all(
                n["type"] in old.values() for n in restored["nodes"] if n["id"] in nodes
            )
            assert execute(restored) == original
            print("PASS 0.2.0 old pins, draft upgrade and restore", list(nodes))

    return upgrade


def check(call, api, forms, args):
    upgrade = prepare_upgrade(call, api, args.previous) if args.previous else None
    kinds, activate = install(call, api, args.bundle)
    if upgrade:
        upgrade(kinds)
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
        assert not desc.get("credentials") and "lookupPublicHost" in json.dumps(desc), (
            desc.keys()
        )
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
        selected = public_choices(call, kinds, flows[0], activate)
        public_reads(call, api, kinds, selected)
        activate(True)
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

        inspect(call, flows[0], flows[2], args.ui.resolve(), activate)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--host", type=Path, default=Path("../../wormation"))
    parser.add_argument(
        "--previous", type=Path, help="Check upgrade from the published 0.2.0 asset"
    )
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
    if (args.ui or args.previous) and not args.public:
        parser.error("--ui and --previous require --public for live choices and runs")
    sys.path.insert(0, str(args.host.resolve() / "crates/plugin-host/fixtures"))
    import forms
    import integration

    with integration.tenant(
        None, worker_binary=integration.ROOT / "target/debug/wormation-worker"
    ) as call:
        check(call, integration, forms, args)
