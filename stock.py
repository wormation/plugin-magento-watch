"""Check anonymous requests against a fixture inside an isolated Docker network."""

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from installed import API, DOWNLOAD, install
from limits import exercise

NODE = "node@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202"
SERVER = """
const fs=require('node:fs'), https=require('node:https');
https.createServer({key:fs.readFileSync('/fixture/key'),cert:fs.readFileSync('/fixture/cert')},(req,res)=>{
    if(req.headers.host!=='magento.watch' || req.method!=='GET' ||
       ['x-wormation-client','authorization','cookie'].some(key=>key in req.headers)){
        console.log('denied');res.writeHead(403).end();return
    }
    console.log(req.url);
    if (fs.existsSync('/fixture/responses.json')) {
        const responses=JSON.parse(fs.readFileSync('/fixture/responses.json'));
        const {file,type,length,status,mode}=responses[Number(req.url.includes('/P2/'))];
        res.setHeader('content-type',type);
        if (mode==='timeout') return;
        if (status===302) res.setHeader('location','https://magento.watch/unexpected');
        if (length) res.setHeader('content-length',length);
        res.writeHead(status);
        const stream=fs.createReadStream('/fixture/'+file);
        if (mode==='cut') {
            stream.once('data',data=>res.write(data,()=>res.destroy()));
            return;
        }
        return stream.pipe(res);
    }
    res.setHeader('content-type','application/json');
    if(req.url==='/api/v1/patches/P1') return res.end(JSON.stringify({data:{id:'P1'}}));
    if(req.url.startsWith('/api/v1/patches/P1/composer.zip?')){
        res.setHeader('content-type','application/zip');return res.end(Buffer.from([80,75,3,4,0]));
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
        "/CN=magento.watch",
        "-keyout",
        "key",
        "-out",
        "csr",
    )
    (folder / "ext").write_text(
        "subjectAltName=DNS:magento.watch\nextendedKeyUsage=serverAuth\n"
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


def verify(api, call, bundle, endpoint, ip, work, worker):
    kinds, activate = install(call, api, bundle)
    flow = call("FlowService/CreateFlow", name="Path check")["flow"]["id"]
    call.sql(
        f"INSERT INTO tenant_network_allowlist(tenant_id,cidr,description,enabled) SELECT tenant_id,'{ip}/32','fixture',true FROM flows WHERE id='{flow}'"
    )
    try:
        call(
            "PluginService/LookupPluginChoices",
            flowId=flow,
            kind=kinds[API],
            field="patchId",
        )
    except RuntimeError as err:
        assert "unavailable" in str(err), err
    else:
        raise AssertionError("public picker reached an allowlisted private host")
    assert not docker("logs", endpoint)
    cfg = {"resource": "patch", "patchId": "P1", "baseUrl": "https://unused.invalid"}
    res = api.run(
        call, kinds[API], dict(cfg, operation="getPatch", useRawData=True), [{}]
    )
    assert json.loads(res["itemsJson"])[0]["body"]["data"]["id"] == "P1"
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
        "/api/v1/patches/P1",
        "/api/v1/patches/P1/composer.zip?version=2.4.7&distribution=magento-community&tests=with",
    ]
    print("Fixed public URLs, anonymous JSON and download, and revocation passed")
    activate(True, choices=False)
    exercise(api, call, kinds, work, lambda: docker("logs", endpoint).splitlines())
    print(
        "Worker peak bytes (cgroup):",
        docker("exec", worker, "cat", "/sys/fs/cgroup/memory.peak"),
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
        docker("network", "create", "--internal", network)
        cleanup.callback(docker, "network", "rm", network)
        endpoint = docker(
            "run",
            "--rm",
            "-d",
            "--network",
            network,
            "--network-alias",
            "magento.watch",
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
                    args.worker,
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
                verify(api, call, args.bundle, endpoint, ip, work, network + "-worker")
        finally:
            cutover.database = original_database
            cutover.process = original_process


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--host", type=Path, default=Path("../../wormation"))
    parser.add_argument(
        "--worker",
        required=True,
        help="Compatible worker image (digest for release checks)",
    )
    main(parser.parse_args())
