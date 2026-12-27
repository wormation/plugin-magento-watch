"""Offline contract, docs, component and packer checks. Run after sh build.sh."""

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from catalog import COMPOSER, DIST, RESOURCES, catalog, form
from installed import examples


def table(routes):
    rows = ["| Resource | Operation | GET relative to API base URL |", "|---|---|---|"]
    for r in routes.values():
        rows.append(f"| {RESOURCES[r['resource']][0]} | {r['label']} | `{r['path']}` |")
    return "\n".join(rows)


def coverage(routes):
    spec = json.loads(Path("openapi.json").read_bytes())
    manifest = tomllib.loads(Path("manifest.toml").read_text())
    assert manifest["hosts"] == ["magento.watch"]
    assert not any(
        manifest.get(k)
        for k in (
            "credential_types",
            "credential_bindings",
            "http_credential",
            "hosts_from_credentials",
            "tenant_hosts",
        )
    )
    assert (
        manifest["version"]
        == tomllib.loads(Path("Cargo.toml").read_text())["package"]["version"]
    )
    cases = json.loads(Path("cases.json").read_bytes())
    assert len(cases) == len(routes) == 21
    available = {}
    for kind in manifest["kinds"]:
        schema = form(kind.endswith(".download"), routes)
        fields = schema["fields"]
        assert [f["name"] for f in fields][:2] == ["resource", "operation"]
        assert not {"credential", "url", "baseUrl", "client"} & {
            f["name"] for f in fields
        }
        grants = set(manifest["execution"][kind]["requires"])
        assert len(schema["lookups"]) == 5
        assert {k for k in grants if k.startswith(("choices:", "lookup:"))} == {
            "choices:" + name for name in schema["lookups"]
        }
        assert ("http" in grants) == kind.endswith(".api")
        for name, route in schema["lookups"].items():
            assert route["publicHost"] == "magento.watch"
            assert route["path"].startswith("/api/v1/")
            assert any(f["name"] == name and f["expression"] for f in fields)
            assert (route.get("bodyMiB") == 10) == (
                kind.endswith(".api") and name in ("patchId", "fixId")
            )
        for option in fields[1]["options"]:
            op = option["value"]
            assert op not in available and option["parents"] == [routes[op]["resource"]]
            available[op] = fields
    for case in cases:
        cfg = case["config"]
        op = cfg["operation"]
        route = routes[op]
        fields = available.pop(op)
        values = {**{f["name"]: f.get("default") for f in fields}, **cfg}
        visible = {
            f["name"]
            for f in fields
            if all(values[k] in opts for k, opts in f.get("showIf", {}).items())
        }
        assert cfg.keys() <= visible, (op, cfg.keys() - visible)
        assert all(
            values.get(f["name"])
            for f in fields
            if f["name"] in visible and f.get("required")
        ), op
        path = urlsplit(case["path"])
        pattern = "/".join(
            "[^/]+" if part.startswith("{") else re.escape(part)
            for part in route["path"].split("/")
        )
        assert re.fullmatch(pattern, path.path) and route["mime"] == case["mime"]
        query = parse_qs(path.query)
        assert query.keys() <= set(route["query"])
        data = spec["paths"]["/api/v1" + route["path"]]["get"]
        assert data["operationId"] == op
        expected = set(re.findall(r"\{(\w+)\}", route["path"]))
        if op.endswith("Search") or "Composer" in op:
            expected.update({"distribution", "version"})
        assert set(route["required"]) == expected
        assert len(route["query"]) == len(set(route["query"]))
        for key in route["query"]:
            field = (
                {"version": "detailVersion", "distribution": "detailDistribution"}.get(
                    key, key
                )
                if op == "getPatch"
                else key
            )
            assert field in visible, (op, key)
        for param in data.get("parameters", []):
            name = param["name"]
            if param["in"] == "path":
                assert "{" + name + "}" in route["path"] and param["required"]
            elif param["required"]:
                assert name in query
            enum = param["schema"].get("enum")
            if enum:
                supported = {
                    "tests": {"with", "without"},
                    "severity": {"critical", "important", "moderate"},
                    "distribution": set(
                        COMPOSER if op == "getPatch" or "Composer" in op else DIST
                    ),
                }
                assert set(enum) == supported[name] and set(query.get(name, [])) <= set(
                    enum
                )
        codes = {"200"}
        if "Composer" in op:
            codes.update(["400", "404", "502"])
        elif op.endswith("Search"):
            codes.add("400")
        elif op == "getPatch":
            codes.update(["400", "404"])
        elif op not in (
            "getHealth",
            "getSecurityBulletins",
            "getPatches",
            "getUpstreamFixes",
        ):
            codes.add("404")
        assert data["responses"].keys() == codes
        for code in codes - {"200"}:
            ref = data["responses"][code]["content"]["application/json"]["schema"][
                "$ref"
            ]
            assert ref.endswith("/ValidationError" if code == "400" else "/Error")
    assert not available
    assert table(routes) in Path("README.md").read_text()
    sample = json.loads(Path("examples.json").read_bytes())
    first = sample["flows"][0]
    pin = first["definition"]["nodes"][1]["type"].split(":")[-1]
    assert re.fullmatch("[0-9a-f]{64}", pin)
    kinds = {
        k: f"tenantpkg.{manifest['id']}.{k}@{manifest['version']}:{pin}"
        for k in manifest["kinds"]
    }
    assert sample == examples(kinds)
    print("All 21 OpenAPI operations, fields, grants, fixtures and documentation agree")


def package():
    local = Path("../../wormation/target/debug/wormation-server")
    cli = (
        os.environ.get("WORMATION_SERVER")
        or shutil.which("wormation-server")
        or str(local)
    )
    wit = subprocess.check_output(
        ["wasm-tools", "component", "wit", "plugin.wasm"], text=True
    )
    assert "export wormation:node/node@0.3.0" in wit and "wasi:" not in wit
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        bundle = tmp / "check.wormation-plugin"

        def pack(manifest, out):
            return subprocess.run(
                [
                    cli,
                    "plugin",
                    "pack",
                    "--manifest",
                    manifest,
                    "--component",
                    "plugin.wasm",
                    "--output",
                    out,
                ],
                text=True,
                capture_output=True,
                check=False,
            )

        result = pack("manifest.toml", bundle)
        assert result.returncode == 0, result.stderr
        shutil.copytree("assets", tmp / "assets")
        for i, grant in enumerate(
            ["http-body-10m", "binary-download", "choices:patchId"]
        ):
            manifest = tmp / "manifest.toml"
            manifest.write_text(
                Path("manifest.toml").read_text().replace(f'"{grant}", ', "")
            )
            bad = pack(manifest, tmp / f"bad-{i}.wormation-plugin")
            assert bad.returncode and "policies" in bad.stderr, bad.stderr
        for change in [
            'hosts = ["other.example"]',
            'hosts = ["magento.watch"]\nhttp_credential = true',
        ]:
            manifest.write_text(
                Path("manifest.toml")
                .read_text()
                .replace('hosts = ["magento.watch"]', change)
            )
            bad = pack(manifest, tmp / "wrong-source.wormation-plugin")
            assert bad.returncode and "lookup" in bad.stderr, bad.stderr
        items = tmp / "items.json"
        items.write_text("[{}]")
        for target in ["plugin.wasm", bundle]:
            for kind in ["magentowatch.api", "magentowatch.download"]:
                test = subprocess.run(
                    [cli, "plugin", "test", target, "--kind", kind, "--items", items],
                    text=True,
                    check=False,
                    capture_output=True,
                )
                expected = (
                    "magento.watch host approval"
                    if kind.endswith(".api")
                    else "Enter an exact release"
                )
                assert test.returncode and expected in test.stderr, test.stderr
    print("WIT, packaging, mismatched policies and offline CLI checks passed")


def verify(path, expected_bundle, expected_component):
    data = Path(path).read_bytes()
    assert hashlib.sha256(data).hexdigest() == expected_bundle
    bundle = json.loads(data)
    component = base64.b64decode(bundle["component"], validate=True)
    assert component == Path("plugin.wasm").read_bytes()
    assert hashlib.sha256(component).hexdigest() == expected_component
    manifest = tomllib.loads(Path("manifest.toml").read_text())
    for key in ("id", "version", "protocol", "kinds"):
        assert bundle["manifest"][key] == manifest[key]
    print(f"{manifest['id']}-{manifest['version']}.wormation-plugin: {expected_bundle}")
    print(f"Component: {expected_component}")


if __name__ == "__main__":
    coverage(catalog())
    package()
    if len(sys.argv) > 1:
        verify(*sys.argv[1:])
