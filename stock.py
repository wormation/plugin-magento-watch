"""Verify two API roots on one isolated HTTPS service with a released worker."""

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from installed import API, DOWNLOAD, account, install, test_connection

WORKER = "ghcr.io/wormation/wormation-worker@sha256:d6074f6430f70f7e43c1e2aaf3915f578e362cda7ac59ae60d45769463cd1695"
NODE = "node@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202"
SERVER = """
const fs=require('node:fs'), https=require('node:https');
const accounts=JSON.parse(fs.readFileSync('/fixture/accounts.json'));
https.createServer({key:fs.readFileSync('/fixture/key'),cert:fs.readFileSync('/fixture/cert')},(req,res)=>{
    const url=new URL(req.url,'https://'+req.headers.host);
    const i=accounts.findIndex(([root,label])=>url.href.startsWith(root+'/') &&
        req.headers['x-wormation-client']===label && !req.headers.authorization);
    if(i<0 || req.method!=='GET'){console.log('denied');res.writeHead(403).end();return}
    const path=url.href.slice(accounts[i][0].length).split('?')[0];
    console.log(i,path);
    res.setHeader('content-type','application/json');
    if(path==='/health') return res.end(JSON.stringify({status:'ok',distributions:['magento-community']}));
    if(path==='/patches/search' && url.searchParams.get('version')==='2.4.7')
        return res.end(JSON.stringify({data:{hits:[{id:'P1',title:'Checkout'}]}}));
    if(path==='/patches/P1') return res.end(JSON.stringify({data:{id:'P1',root:i,echo:accounts[i][1]}}));
    if(path==='/patches/P1/composer.zip'){
        res.setHeader('content-type','application/zip');return res.end(Buffer.from([80,75,3,4,i]));
    }
    res.writeHead(404).end();
}).listen(443);
"""


def docker(*args, **kw):
    return subprocess.check_output(
        ["docker", *args], text=True, timeout=90, **kw
    ).strip()


def certs(folder):
    def ssl(*args):
        subprocess.run(["openssl", *args], cwd=folder, check=True, capture_output=True)

    ssl(
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-x509",
        "-days",
        "1",
        "-subj",
        "/CN=Fixture CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
    )
    ssl(
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=watch.example.org",
        "-keyout",
        "key",
        "-out",
        "csr",
    )
    (folder / "ext").write_text(
        "subjectAltName=DNS:watch.example.org\nextendedKeyUsage=serverAuth\n"
    )
    ssl(
        "x509",
        "-req",
        "-in",
        "csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        "ext",
        "-out",
        "cert",
    )
    (folder / "ca.key").unlink()


def verify(api, call, bundle, endpoint, ip, accounts):
    kinds, connection, activate = install(call, api, bundle)
    activate(True)
    flow = call("FlowService/CreateFlow", name="Path check")["flow"]["id"]
    call.sql(
        f"INSERT INTO tenant_network_allowlist(tenant_id,cidr,description,enabled) SELECT tenant_id,'{ip}/32','fixture',true FROM flows WHERE id='{flow}'"
    )
    for i, (base, label) in enumerate(accounts):
        cred = account(call, connection, base + "/", label, f"Mirror {i}")
        test_connection(call, cred)
        page = call(
            "PluginService/LookupPluginChoices",
            kind=kinds[API],
            credentialId=cred,
            flowId=flow,
            field="patchId",
            parents={
                "detailDistribution": "magento-community",
                "detailVersion": "2.4.7",
            },
        )
        assert page["choices"][0]["value"] == "P1"
        cfg = {
            "credential": cred,
            "resource": "patch",
            "patchId": "P1",
            "baseUrl": "https://unused.invalid",
        }
        res = api.run(
            call, kinds[API], dict(cfg, operation="getPatch", useRawData=True), [{}]
        )
        assert (
            label not in json.dumps(res)
            and json.loads(res["itemsJson"])[0]["body"]["data"]["root"] == i
        )
        file = api.run(
            call,
            kinds[DOWNLOAD],
            dict(cfg, operation="getPatchComposerBundle", version="2.4.7"),
            [{}],
        )
        assert json.loads(file["itemsJson"])[0]["binary"]["size"] == 5
    activate(False)
    try:
        result = api.run(
            call,
            kinds[DOWNLOAD],
            dict(cfg, operation="getPatchComposerBundle", version="2.4.7"),
            [{}],
        )
        assert result["status"] == "failed", "download succeeded after revocation"
    except RuntimeError as err:
        assert "approv" in str(err).lower(), err
    assert docker("logs", endpoint).splitlines() == [
        f"{i} {path}"
        for i in range(2)
        for path in (
            "/health",
            "/patches/search",
            "/patches/P1",
            "/patches/P1/composer.zip",
        )
    ]
    print(
        "Both credential roots: connection test, lookup, redaction, JSON and download passed"
    )


def main(args):
    root = args.host.resolve()
    sys.path.insert(0, str(root / "crates/plugin-host/fixtures"))
    import cutover
    import integration as api

    network = "watch-test-" + secrets.token_hex(6)
    with ExitStack() as cleanup:
        work = Path(
            cleanup.enter_context(tempfile.TemporaryDirectory(dir="target"))
        ).resolve()
        certs(work)
        accounts = [
            ("https://watch.example.org/" + path, secrets.token_hex(20))
            for path in ("a/api/v1", "b/proxy/api/v1")
        ]
        (work / "accounts.json").write_text(json.dumps(accounts))
        docker("network", "create", "--internal", network)
        cleanup.callback(docker, "network", "rm", network)
        endpoint = docker(
            "run",
            "--rm",
            "-d",
            "--network",
            network,
            "--network-alias",
            "watch.example.org",
            "-v",
            f"{work}:/fixture:ro",
            NODE,
            "node",
            "-e",
            SERVER,
        )
        cleanup.callback(docker, "rm", "-f", endpoint)
        ip = docker(
            "inspect",
            "-f",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            endpoint,
        )
        # Keep the fixture's server, temporary DB, RPC client and key generation.
        # Route only its worker process through the stock container on this network.
        original_database = cutover.database
        original_process = cutover.process
        worker = root / "target/debug/wormation-worker"

        @contextmanager
        def db():
            with original_database() as (cid, port):
                docker("network", "connect", "--alias", "database", network, cid)
                yield cid, port

        @contextmanager
        def process(binary, env, cwd, **options):
            if binary != worker:
                with original_process(binary, env, cwd, **options) as proc:
                    yield proc
                return
            private = (
                Path(env["WORMATION_CREDENTIALS_PRIVATE_KEY_FILE"]).read_text().strip()
            )
            name = network + "-worker"
            with subprocess.Popen(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--name",
                    name,
                    "--network",
                    network,
                    "-e",
                    "DATABASE_URL",
                    "-e",
                    "WORMATION_CREDENTIALS_PRIVATE_KEY",
                    "-e",
                    "SSL_CERT_FILE=/ca.pem",
                    "-v",
                    f"{work}/ca.pem:/ca.pem:ro",
                    WORKER,
                ],
                stdout=subprocess.DEVNULL,
                env=dict(
                    os.environ,
                    DATABASE_URL=f"postgres://postgres:{cutover.PASSWORD}@database:5432/postgres",
                    WORMATION_CREDENTIALS_PRIVATE_KEY=private,
                ),
            ) as proc:
                try:
                    yield proc
                finally:
                    if proc.poll() is None:
                        docker("rm", "-f", name)

        cutover.database = db
        cutover.process = process
        try:
            with api.tenant(None, worker_binary=worker) as call:
                verify(api, call, args.bundle, endpoint, ip, accounts)
        finally:
            cutover.database = original_database
            cutover.process = original_process


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--host", type=Path, default=Path("../../wormation"))
    main(parser.parse_args())
