# Magento Watch for Wormation

Check whether a Magento Open Source, Adobe Commerce or Mage-OS release is supported,
which bulletins affect it, and which fixes are available. **Magento Watch** reads
JSON. **Magento Watch Download** saves a Composer ZIP or package diff for review.
Both nodes use GET requests. They never run commands, apply patches or follow
links returned by the service.

## Get started

Both nodes call `https://magento.watch/api/v1` directly. No credential, API key
or client label is needed.

1. Use Wormation 0.71.0+ on the server, all workers and the Admin UI
   with protocol `0.3.0` enabled. Upload
   `magento-watch-0.3.0.wormation-plugin` in the tenant's plugin manager.
   Review its provenance and the unsigned package warning.
2. Under **Manage capabilities**, approve the destination `magento.watch` and
   **Binary download** for the download node. Review each optional field
   lookup before granting it. Enable the package.
3. Add **Integrations → Magento Watch**, select **Version → Get latest** and run
   with one input item. Read `{{ $json.version }}` from the result.
   To check service availability use **Service → Check health**.

For 0.2.0, keep the old version enabled and review the upgrade in a draft.
Existing field names, literal IDs and expressions are preserved.
When upgrading a draft from 0.1.0, use the new nodes and review the destination:
all requests go to the public service. Re-enter any ID-first mappings in the
ID, Version and Composer package fields. Keep previous versions enabled for
existing pinned runs.

## Build a flow

Import [examples.json](examples.json) to try three manual flows. The examples pin the
component digest. For a different build use the matching CI examples or regenerate
them with `installed.py --export` below.

- **EOL report** filters **Version → List all** on `isEOLVersion`. Use **Get
  release and requirements** for `systemRequirements`. Some fields can be null.
- **Bulletin alert** checks `2.4.7` and logs the recommended release for a
  `vulnerable` result. Map `{{ $json.version }}` from inventory to check multiple
  releases. Branch on `status` (`vulnerable`, `secure`, `eol`, `unknown`).
  Inspect `vulnerableTo` for bulletin IDs. **List receiving security updates**
  describes lifecycle support; a supported release can still be vulnerable.
- **Find and download a patch for review** searches `checkout`, keeps `status`
  equal to `ok`, and maps `{{ $json.id }}` and `{{ $json.version }}` into a ZIP
  download. Set the same distribution in both nodes. Inspect the result before use.

### Find the right record

Search **Resource**, then **Operation**. Enter values directly or map
`{{ $json.id }}` and `{{ $json.version }}` from a preceding list or search
step. In a saved flow, choose **Look up** to fetch public choices. Search by
title or ID and press Enter. Each submission makes one read from the worker.
Magento Watch receives the declared parameters, without your search text.
Only the chosen value is saved in the draft. The worker
returns up to 100 matches within 32 KiB. Narrow your search if there are more.
The two unfiltered patch and fix lists allow 10 MiB each; other lookups use
2 MiB. No account is needed. A denied grant, expression parent, offline
service or missing package list still allows manual entry and mapping.

Choose the distribution before looking up a version. On downloads choose
the exact version before the patch or fix and choose an ID before the package.
Review dependent values after changing a selection. The full catalog ID
pickers on detail reads also work without a distribution.

- **Security bulletin:** filter by severity and inclusive publication date
  (`YYYY-MM-DD`). For details, enter an ID such as `APSB24-40` or map the
  ID from a list result.
- **Quality patch:** enter an ID alone, add a distribution, or also specify the
  exact release for installation details. A version requires a distribution.
- **Search:** use an exact release including its suffix. Text or comma-separated
  modules and categories rank results. The **Ranked result limit** is 1–50.
  Leave all ranking inputs blank for list mode, which can return more results.
  **Fixed in version** filters upstream fixes. Inapplicable patches and excluded
  fixes are omitted by default.
- **Download:** select Magento Open Source or Adobe Commerce. Enter the exact
  version and ID. To find compatible versions, inspect `applicableVersions`
  in **Get patch** or `affectedVersions` in **Get upstream fix**.
  Try `AC-10698` on `2.4.7-p5` with `magento/module-google-gtag`, or
  `magento2-40884` on `2.4.7` with `magento/module-catalog`. The latter maps to
  vendor `magento` and filename `module-catalog.patch`. Choose **Vendor and
  filename** for an explicit file. Quality patches include tests by default.
  **Allow unmatched release** is off because a fix may fail to apply. To pin
  the cache entry, supply the first 12 hexadecimal characters of the QPT commit
  or upstream `pr.headCommit`.

### Results and troubleshooting

Each input makes one request. Details and health return one object. Keyed
collections emit their values in service order. Search and version-specific
lists emit each hit with `distribution`, `version`, `mode`, `status` and
`coverage`. No hits with `ok` produces zero items. `unknown` and `unknown-version`
produce one `statusOnly: true` item without an ID, retaining `knownVersions`
when provided. Check `status` before downloading. **Raw data (full response)**
returns one `{status, headers, body}` per successful read, including empty
lists, keyed data and `_meta`. Headers are limited to content and cache metadata.

Downloads return a run-local reference. Example shape:

```json
{"id":"AC-10698","distribution":"magento-community","version":"2.4.7-p5",
 "filename":"AC-10698-composer.zip","contentType":"application/zip",
 "binary":{"id":"<run-local object ID>","size":1234}}
```

Full catalogs allow one input and a 10 MiB reply. Other reads allow up to
1,024 inputs with 2 MiB per reply. Split requests before reaching 100,000
output items or 16 MiB of JSON. Downloads allow 16 inputs and 64 MiB total.
Each workflow request has a 25-second timeout. Worker time, memory and fuel
limits also apply. Prefer a version-specific search for large catalogs.
The nodes use the flow's stop or error-output
policy and disable automatic retries.

For 400 check distribution, version and filters. For 404 verify ID and file
compatibility. For 429 wait before retrying; for 502 check upstream availability.
For access or timeout errors check host approval, download grants and worker network
policy. Use the final HTTPS root directly; redirects are disabled.

## API coverage

The first 17 operations belong to `magentowatch.api`; the last four to
`magentowatch.download`. See [cases.json](cases.json) for example configurations,
wire paths and synthetic outputs for every operation.

| Resource | Operation | GET relative to API base URL |
|---|---|---|
| Version | Get latest | `/{distribution}/versions/latest` |
| Version | List all | `/{distribution}/versions` |
| Version | List supported | `/{distribution}/versions/supported` |
| Version | List receiving security updates | `/{distribution}/versions/secure` |
| Version | Get release and requirements | `/{distribution}/versions/{version}` |
| Version | Get security report | `/{distribution}/versions/{version}/security` |
| Security bulletin | List | `/security-bulletins` |
| Security bulletin | Get bulletin | `/security-bulletins/{id}` |
| Quality patch | List for version | `/{distribution}/versions/{version}/patches` |
| Quality patch | Search | `/patches/search` |
| Quality patch | Get patch | `/patches/{id}` |
| Quality patch | List full catalog | `/patches` |
| Upstream fix | List for version | `/{distribution}/versions/{version}/upstream-fixes` |
| Upstream fix | Search | `/upstream-fixes/search` |
| Upstream fix | Get upstream fix | `/upstream-fixes/{id}` |
| Upstream fix | List full catalog | `/upstream-fixes` |
| Service | Check health | `/health` |
| Quality patch | Download Composer ZIP | `/patches/{id}/composer.zip` |
| Quality patch | Download package diff | `/patches/{id}/composer/{vendor}/{file}` |
| Upstream fix | Download Composer ZIP | `/upstream-fixes/{id}/composer.zip` |
| Upstream fix | Download package diff | `/upstream-fixes/{id}/composer/{vendor}/{file}` |

## Build and verification

Use Python 3.11+, Rust 1.99.0 with `wasm32-unknown-unknown`, `wasm-tools`
1.264.0 and `wormation-server` 0.71.0+ on PATH (or set `WORMATION_SERVER` for `check.py`).
The guest uses SDK 0.10.0 and protocol 0.3.0.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
sh build.sh
python3 check.py
bundle=target/magento-watch-0.3.0.wormation-plugin
wormation-server plugin pack --manifest manifest.toml --component plugin.wasm --output "$bundle"
```

For installed tests provide a Wormation 0.71.0+ checkout with built debug server,
worker and Admin UI dependencies including `buf`. The fixtures use disposable
PostgreSQL in Docker. `stock.py` additionally requires OpenSSL and checks
anonymous HTTPS requests on an internal Docker network. Only `--public` contacts
Magento Watch. The UI test requires Playwright Chromium and built Admin UI assets.
Set `WORKER_IMAGE` to a compatible worker built from the same checkout, or
the reviewed worker image digest for release verification. Use a Docker
host with cgroup v2 for peak memory reporting. The boundary fixture logs
byte counts and SHA-256 digests and checks the contents in PostgreSQL,
including individual JSON items larger than `buf curl`'s 4 MiB limit.

```sh
python3 -B installed.py "$bundle" --host ../../wormation --export
python3 -B stock.py "$bundle" --host ../../wormation --worker "$WORKER_IMAGE"
python3 -B installed.py "$bundle" --host ../../wormation --public --ui ../../wormation/admin-ui/dist --previous dist/release/magento-watch-0.2.0.wormation-plugin
```

CI uses plugin-release-action v1.19.0 for packing and independent verification,
and pins the Wormation v0.71.0 core checkout, worker and Admin UI images.

Pull requests use read-only CI. A manual GitHub Actions run or release tag also
compares the live schema and checks all 21 operations, ZIP members and
inspectors. Review schema changes separately before replacing `openapi.json`,
its digest in `catalog.py`, fixtures and this table. Builds never fetch a schema.

For GitHub `wormation/plugin-magento-watch`, set the `wormation-plugin` topic
and protect `v*` tags. Match the tag to the manifest and Cargo package version.
After checks pass, the pinned `wormation/plugin-release-action` reusable workflow
independently verifies and publishes one unsigned `magento-watch-<version>.wormation-plugin`.
Verify both bundle and component SHA-256 values. Keep older versions enabled for
pinned runs and test upgrades in drafts. Never replace a published asset.

## Attribution

Plugin code and original watch icon: [MIT](LICENSE). The unmodified
[OpenAPI snapshot](https://magento.watch/openapi.json) from
[magento.watch](https://magento.watch/api), API 1.0.0, retrieved 2026-12-25,
is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
SHA-256: `6394d0c6a9081c14b3b516627ab35068f9341f3322fc9d0f34c8f0e3e15e9ae5`.
The operation table and route metadata adapt that schema. Upstream patches,
diffs and CVE texts retain their own licenses. See the [service terms](https://magento.watch/terms).
