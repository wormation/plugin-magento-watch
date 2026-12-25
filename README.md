# Magento Watch for Wormation

Check whether a Magento Open Source, Adobe Commerce or Mage-OS release is supported,
which bulletins affect it, and which fixes are available. **Magento Watch** reads
JSON. **Magento Watch Download** saves a Composer ZIP or package diff for review.
Both nodes use GET requests. They never run commands, apply patches or follow
links returned by the service.

## Set up the connection

1. Use a Wormation installation with protocol `0.3.0` enabled and support for
   declared lookups on every worker (0.62.0+, tested on 0.64.0). Upload
   `magento-watch-0.1.0.wormation-plugin` in the tenant's plugin manager.
   Review its provenance and the unsigned package warning.
2. Under **Manage capabilities**, approve **Magento Watch connection** for both
   kinds. Review the individual lookup grants (three read fields and ten download
   fields) and approve **Binary download** for the download node. Enable the package.
   Manual entry still works without lookup grants.
3. Add **Integrations → Magento Watch** and create a connection:

   | Field | Public service value |
   |---|---|
   | API base URL | `https://magento.watch/api/v1` |
   | Client label | `wormation-magento-watch-public` |

   The public API requires no key. Wormation requires a masked field for a saved
   header connection. **Enter the public label exactly as shown. Never enter
   a password, token or store key.** The worker sends it as `X-Wormation-Client`.
4. Test the connection (`GET /health`), select **Version → Get latest** and run
   with one input item. Read `{{ $json.version }}` from the result.

The connection controls the destination for tests, lookups, reads and downloads.
For a compatible mirror use its complete HTTPS API root, including any prefix
such as `/team/api/v1`. Use plain path segments, without query, fragment or
embedded credentials. A trailing slash is optional. There is no node URL override
or fallback. A private destination also needs tenant network approval.

## Build a flow

Import [examples.json](examples.json) and select your connection for each step.
It contains three manual flows and no credential IDs. The examples pin the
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

Select **Resource**, then **Operation**. Use **Look up** after entering literal
parents. Each lookup sends one request with the selected connection. Changing
fields or saving the draft does not contact Magento Watch. Lookups return at
most 100 choices within 2 MiB. Narrow the search, enter a value directly, or
map an expression if choices are unavailable. The global version and catalog
responses are keyed maps; use a preceding list operation to supply their values.

- **Security bulletin:** filter by severity and inclusive publication date
  (`YYYY-MM-DD`). For details, enter an ID such as `APSB24-40` or look up
  bulletins affecting a particular release.
- **Quality patch:** enter an ID alone, add a distribution, or also specify the
  exact release for installation details. A version requires a distribution.
- **Search:** use an exact release including its suffix. Text or comma-separated
  modules and categories rank results. The **Ranked result limit** is 1–50.
  Leave all ranking inputs blank for list mode, which can return more results.
  **Fixed in version** filters upstream fixes. Inapplicable patches and excluded
  fixes are omitted by default.
- **Download:** select Magento Open Source or Adobe Commerce. Start with a
  version to find an ID, or **Start with ID** to look up compatible versions.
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
Worker time, memory and fuel limits also apply. Prefer a version-specific
search for large catalogs. The nodes use the flow's stop or error-output
policy and disable automatic retries.

For 400 check distribution, version and filters. For 404 verify ID and file
compatibility. For 429 wait before retrying; for 502 check upstream availability.
For access or timeout errors check the connection, grants and worker network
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
1.264.0 and `wormation-server` on PATH (or set `WORMATION_SERVER` for `check.py`).

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
sh build.sh
python3 check.py
bundle=target/magento-watch-0.1.0.wormation-plugin
wormation-server plugin pack --manifest manifest.toml --component plugin.wasm --output "$bundle"
```

For installed tests provide a Wormation 0.64.0 checkout with built debug server,
worker and Admin UI dependencies including `buf`. The fixtures use disposable
PostgreSQL in Docker. `stock.py` additionally requires OpenSSL and tests two
HTTPS roots on an internal Docker network. Only `--public` and `--ui` contact
Magento Watch. The UI test requires Playwright Chromium and built Admin UI assets.

```sh
python3 -B installed.py "$bundle" --host ../../wormation --export
python3 -B stock.py "$bundle" --host ../../wormation
python3 -B installed.py "$bundle" --host ../../wormation --public --ui ../../wormation/admin-ui/dist
```

Pull requests use read-only CI. A manual GitHub Actions run or release tag also
compares the live schema and checks all 21 operations, ZIP members, lookups and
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
