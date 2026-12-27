"""Exercise the installed plugin over TLS with standard worker budgets."""

import hashlib
import json
import uuid
import zipfile

from installed import API, DOWNLOAD

MIB = 1024 * 1024
ZIP = "application/zip"
DIFF = "text/x-diff"
JSON = "application/json"
JSON_PREFIX = b'{"data":{"P1":{"id":"P1","description":"'
JSON_SUFFIX = b'"}}}'


def fixture(path, mime, size):
    def diff(out, length):
        prefix = b"--- a/file\n+++ b/file\n@@ -1 +1 @@\n-old\n+"
        out.write(prefix)
        remaining = length - len(prefix) - 1
        while remaining:
            count = min(65536, remaining)
            out.write(b"x" * count)
            remaining -= count
        out.write(b"\n")

    if mime == ZIP:
        name = "P1/magento/test.patch"
        with (
            zipfile.ZipFile(path, "w") as archive,
            archive.open(zipfile.ZipInfo(name), "w") as member,
        ):
            diff(member, size - 98 - 2 * len(name))
    elif mime == DIFF:
        with path.open("wb") as out:
            diff(out, size)
    else:
        with path.open("wb") as out:
            out.write(JSON_PREFIX)
            remaining = size - len(JSON_PREFIX) - len(JSON_SUFFIX)
            while remaining:
                count = min(65536, remaining)
                out.write(b"x" * count)
                remaining -= count
            out.write(JSON_SUFFIX)
    assert path.stat().st_size == size
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def exercise(api, call, kinds, work, requests):
    config = {"resource": "patch", "version": "2.4.7", "patchId": "{{ $json.id }}"}
    run_id = None

    def rpc(method, **params):
        nonlocal run_id
        result = call(method, **params)
        if method.endswith("/StartRun"):
            run_id = uuid.UUID(result["runId"])
        return result

    def run(cfg, responses, count=1, *, collect=False, expected=None, gets=None):
        kind = DOWNLOAD if "Composer" in cfg["operation"] else API
        (work / "responses.json").write_text(json.dumps(responses))
        before = len(requests())
        items = [
            {"id": "P2" if i and len(responses) > 1 else "P1"} for i in range(count)
        ]
        if kind == API and not expected:
            # buf curl refuses individual messages over 4 MiB. Check the actual
            # persisted payload before any editor paging or transport limits.
            flow = call("FlowService/CreateFlow", name="Catalog boundary")["flow"]
            (start,) = flow["nodes"]
            flow["nodes"].append(
                {"id": "step", "type": kinds[API], "configJson": json.dumps(cfg)}
            )
            flow["edges"] = [{"from": start["id"], "to": "step"}]
            rpc("RunService/StartRun", flowId=flow["id"], draft=flow, inputJson="[{}]")
            call("RunService/WatchRun", runId=str(run_id))
            state = call("RunService/GetRun", runId=str(run_id))["state"]["run"]
            assert state["status"] == "succeeded", state.get("error")
            path = "0,body,data,P1" if cfg["useRawData"] else "0"
            stored = call.sql(f"""SELECT items #>> '{{{path},id}}',
                octet_length(items #>> '{{{path},description}}') FROM node_run_outputs
                WHERE run_id='{run_id}' AND node_id='step' AND port='main' AND item_count=1""")
            assert (
                stored
                == f"P1|{responses[0]['bytes'] - len(JSON_PREFIX) - len(JSON_SUFFIX)}"
            ), stored
            assert len(requests()) == before + 1
            print(cfg["operation"], "raw" if cfg["useRawData"] else "typed", stored)
            return
        result = api.run(rpc, kinds[kind], cfg, items, collect=collect)
        assert len(requests()) - before == (count if gets is None else gets), cfg
        error = result.get("error", "")
        rows = json.loads(result.get("itemsJson") or "[]")
        print(cfg["operation"], count, result.get("status"), error[:180])
        assert "PRIVATE_MARKER" not in str(result.get("failures", [])) + error
        if expected:
            assert result["status"] == "failed" and not rows and expected in error, (
                error
            )
        else:
            assert result["status"] == "succeeded", error
            assert len(rows) == count - int(collect)
        if collect:
            assert len(result["failures"]) == 1 and "64 MiB" in str(result["failures"])
        stored = call.sql(
            f"SELECT count(*) FROM binary_objects WHERE run_id='{run_id}'"
        )
        assert int(stored) == (len(rows) if kind == DOWNLOAD else 0)
        for i, row in enumerate(rows):
            spec = responses[min(i, len(responses) - 1)]
            oid = uuid.UUID(row["binary"]["id"])
            assert (
                row["binary"]["size"] == spec["bytes"]
                and row["contentType"] == spec["type"]
            )
            assert row["filename"] == (
                items[i]["id"] + "-composer.zip"
                if spec["type"] == ZIP
                else "test.patch"
            )
            actual = call.sql(f"""SELECT encode(sha256(string_agg(c.data,''::bytea ORDER BY c.number)),'hex')
                FROM binary_chunks c JOIN binary_objects o ON o.id=c.object_id AND o.tenant_id=c.tenant_id
                WHERE o.id='{oid}' AND o.run_id='{run_id}' AND o.size={spec["bytes"]}""")
            assert actual == spec["digest"], (actual, spec)

    def response(mime, size, chunked=False, slot="first"):
        digest = fixture(work / slot, mime, size)
        print(mime, size, "chunked" if chunked else "fixed", digest)
        return {
            "file": slot,
            "type": mime,
            "length": 0 if chunked else size,
            "bytes": size,
            "status": 200,
            "digest": digest,
        }

    bundle = dict(config, operation="getPatchComposerBundle")
    single = dict(config, operation="getPatchComposerFile", patchPackage="magento/test")
    for mime, cfg in [(ZIP, bundle), (DIFF, single)]:
        for chunked in (False, True):
            for delta in (-1, 0, 1):
                spec = response(mime, 64 * MIB + delta, chunked)
                run(cfg, [spec], expected="64 MiB" if delta > 0 else None)
            first = response(mime, 32 * MIB, chunked)
            second = response(mime, 32 * MIB, chunked, "second")
            run(cfg, [first, second], 2)
            second = response(mime, 32 * MIB + 1, chunked, "second")
            run(cfg, [first, second], 2, expected="64 MiB")
            if not chunked:
                run(cfg, [first, second], 2, collect=True)
            run(
                cfg,
                [first, dict(second, mode="cut", length=32 * MIB)],
                2,
                expected="64 MiB",
            )
    small = response(ZIP, 512)
    run(bundle, [small], 16)
    run(bundle, [small], 17, expected="16 files", gets=0)
    for resource, op, limit in [
        ("patch", "getPatches", 10),
        ("fix", "getUpstreamFixes", 10),
        ("bulletin", "getSecurityBulletins", 2),
    ]:
        for delta in (0, 1):
            spec = response(JSON, limit * MIB + delta, chunked=bool(delta))
            for raw in (False, True):
                cfg = {"resource": resource, "operation": op, "useRawData": raw}
                run(cfg, [spec], expected="size limit" if delta else None)
    (work / "error").write_text("PRIVATE_MARKER")
    for status, mime, mode, reason in [
        (429, JSON, "", "Wait"),
        (502, JSON, "", "unavailable"),
        (503, JSON, "", "health"),
        (302, JSON, "", "redirect"),
        (206, JSON, "", "206"),
        (200, "text/html", "", "Unexpected"),
        (200, JSON, "", "Unexpected"),
        (200, JSON, "timeout", "timeout"),
    ]:
        run(
            {"resource": "patch", "operation": "getPatch", "patchId": "P1"},
            [{"file": "error", "type": mime, "status": status, "mode": mode}],
            expected=reason,
        )
