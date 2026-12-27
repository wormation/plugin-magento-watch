use super::*;
use request::Action;
use serde_json::json;
use wormation_plugin_sdk::guest_v3::{BatchWindow, PortItems, host::HttpResponse};

const ROOT: &str = "https://magento.watch/api/v1";
fn plan(kind: &str, c: Value) -> Result<request::Plan> {
    Action::new(kind, &c, &routes(), 1)?.request(|name| Ok(c[name].clone()))
}
fn reply(body: &str) -> HttpResponse {
    HttpResponse {
        status: 200,
        body: body.as_bytes().to_vec(),
        headers: vec![
            (
                "Content-Type".into(),
                "application/json; charset=utf-8".into(),
            ),
            ("Set-Cookie".into(), "hidden".into()),
        ],
    }
}
fn items(c: Value, body: &str) -> Result<Vec<String>> {
    Action::new(API, &c, &routes(), 1)?.items(reply(body))
}

#[test]
fn all_operations_are_available_without_a_connection() {
    let mut routes = routes();
    for desc in MagentoWatch::descriptors() {
        let schema: Value = serde_json::from_str(&desc.config_schema).unwrap();
        let lookups = schema["lookups"].as_object().unwrap();
        assert_eq!(lookups.len(), 5);
        for (field, route) in lookups {
            assert_eq!(route["publicHost"], "magento.watch");
            assert!(route.get("connection").is_none());
            assert_eq!(
                route["bodyMiB"] == 10,
                desc.kind == API && matches!(field.as_str(), "patchId" | "fixId")
            );
        }
        assert!(!desc.config_schema.contains("credential"));
        for option in schema["fields"][1]["options"].as_array().unwrap() {
            let id = option["value"].as_str().unwrap();
            let r = routes.remove(id).unwrap();
            assert_eq!(option["parents"], json!([r.resource]));
            assert_eq!(desc.kind == API, r.mime == "application/json");
        }
    }
    assert!(routes.is_empty());
}

#[test]
fn every_route_and_response() {
    let cases: Value = serde_json::from_str(include_str!("../cases.json")).unwrap();
    let mut routes = routes();
    for entry in cases.as_array().unwrap() {
        let c = entry["config"].clone();
        let op = c["operation"].as_str().unwrap();
        let kind = if entry["mime"] == "application/json" {
            API
        } else {
            DOWNLOAD
        };
        let a = Action::new(kind, &c, &routes, 1).unwrap();
        let p = a.request(|name| Ok(c[name].clone())).unwrap();
        assert_eq!(p.http.method, "GET");
        let max_mib = match a.route.shape {
            Shape::Catalog => 10,
            Shape::Zip | Shape::Diff => 64,
            _ => 2,
        };
        assert_eq!(p.http.max_response_bytes as usize, max_mib * MIB);
        assert_eq!(p.http.timeout_ms, 25_000);
        assert!(p.http.body.is_none());
        assert_eq!(
            p.http.url,
            format!("{ROOT}{}", entry["path"].as_str().unwrap()),
            "{op}"
        );
        assert_eq!(
            p.http.headers,
            vec![("Accept".into(), entry["mime"].as_str().unwrap().into())]
        );
        let output = if kind == API {
            a.items(reply(&entry["reply"].to_string()))
        } else {
            p.download(&entry["reply"].to_string())
        }
        .unwrap();
        let parsed: Vec<Value> = output
            .iter()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(json!(parsed), entry["items"], "{op}");
        routes.remove(op).unwrap();
    }
    assert!(routes.is_empty())
}

#[test]
fn defaults_and_boundaries() {
    assert_eq!(
        plan(
            API,
            json!({"version":"..","query":42,"baseUrl":"https://unused.invalid"})
        )
        .unwrap()
        .http
        .url,
        format!("{ROOT}/magento-community/versions/latest")
    );
    for bad in [
        json!({"useRawData":"false"}),
        json!({"resource":"patch"}),
        json!({"distribution":"bad"}),
        json!({"operation":"getVersion","version":"%2fother"}),
        json!({"operation":"getVersion","version":"latest"}),
        json!({"resource":"patch","operation":"getPatch","patchId":"abc","detailVersion":"1"}),
    ] {
        assert!(plan(API, bad).is_err())
    }
    let routes = routes();
    let injected =
        json!({"credential":{"url":"https://ignored.invalid/api/v1"},"client":"ignored"});
    let public = plan(API, injected).unwrap().http;
    assert_eq!(public.url, plan(API, json!({})).unwrap().http.url);
    assert_eq!(
        public.headers,
        vec![("Accept".into(), "application/json".into())]
    );
    assert!(Action::new(DOWNLOAD, &json!({}), &routes, 17).is_err());
    assert!(
        Action::new(
            API,
            &json!({"resource":"patch","operation":"getPatches"}),
            &routes,
            2
        )
        .is_err()
    );
    assert!(Action::new(API, &json!({}), &routes, 1025).is_err());
    for since in ["2025-02-29", "2024-04-31", "2024-01-00", "2024-1-2"] {
        assert!(
            plan(
                API,
                json!({"resource":"bulletin","operation":"getSecurityBulletins","since":since})
            )
            .is_err()
        )
    }
    for limit in [json!(51), json!(0), json!(2.5), json!(false)] {
        assert!(plan(API,json!({"resource":"patch","operation":"getPatchSearch","version":"2.4.7","limit":limit})).is_err())
    }
}

#[test]
fn public_downloads_and_safe_files() {
    let mut c = json!({"resource":"patch","operation":"getPatchComposerFile","patchId":"A","version":"2.4.7","patchPackage":"magento/module-tax","distribution":"magento-commerce","baseUrl":"https://ignored.invalid"});
    let p = plan(DOWNLOAD, c.clone()).unwrap();
    assert!(
        p.http
            .url
            .starts_with("https://magento.watch/api/v1/patches/A/")
    );
    assert_eq!(p.filename, "module-tax.patch");
    assert_eq!(p.version, "2.4.7");
    assert_eq!(p.id, "A");
    for (status, mime, size) in [
        (206, "text/x-diff", 10),
        (200, "text/html", 10),
        (200, "text/x-diff", 0),
    ] {
        assert!(p.download(&json!({"status":status,"headers":{"content-type":mime},"binary":{"id":"b","size":size}}).to_string()).is_err())
    }
    c["patchPackage"] = json!("a/b/c");
    assert!(plan(DOWNLOAD, c.clone()).is_err());
    c["fileMode"] = json!("file");
    c["vendor"] = json!("magento");
    c["file"] = json!("manual.patch");
    assert_eq!(plan(DOWNLOAD, c.clone()).unwrap().filename, "manual.patch");
    c["distribution"] = json!("mage-os");
    assert!(plan(DOWNLOAD, c).is_err());
}

#[test]
fn preserve_order_empty_unknown_and_raw() {
    let c = json!({"resource":"version","operation":"getVersions"});
    let body = r#"{"data":{"b":{"version":"b"},"a":{"version":"a"}},"_meta":{}}"#;
    assert_eq!(
        items(c.clone(), body).unwrap(),
        [r#"{"version":"b"}"#, r#"{"version":"a"}"#]
    );
    let raw = items(json!({"useRawData":true}), body).unwrap();
    assert!(raw[0].contains("_meta"));
    assert!(!raw[0].contains("hidden"));
    for bad in ["bad", "null", r#"{"data":[]}"#, r#"{"data":{"a":4}}"#] {
        assert!(items(c.clone(), bad).is_err())
    }
    let hits = json!({"resource":"fix","operation":"getUpstreamFixSearch"});
    let mut report = json!({"data":{"hits":[],"status":"ok","mode":"list","coverage":{},"distribution":"mage-os","version":"4.2.0"}});
    assert!(items(hits.clone(), &report.to_string()).unwrap().is_empty());
    for status in ["unknown", "unknown-version"] {
        report["data"]["status"] = json!(status);
        report["data"]["knownVersions"] = json!(["2.4.7"]);
        let row = items(hits.clone(), &report.to_string()).unwrap();
        assert!(
            row[0].contains("statusOnly")
                && row[0].contains("knownVersions")
                && !row[0].contains("\"id\"")
        );
    }
    for code in [302, 400, 404, 429, 502] {
        let mut r = reply("secret");
        r.status = code;
        let msg = Action::new(API, &c, &routes(), 1)
            .unwrap()
            .items(r)
            .unwrap_err();
        assert!(msg.contains(&code.to_string()) && !msg.contains("secret"))
    }
}

fn window(offset: u32, count: usize, collect: bool) -> Context {
    Context {
        node_id: "node".into(),
        run_id: "run".into(),
        resumed: false,
        config: "{}".into(),
        inputs: vec![PortItems {
            port: "main".into(),
            items: json!(vec![json!({}); count]).to_string(),
        }],
        batch: Some(BatchWindow { offset, total: 17 }),
        collect_item_errors: collect,
    }
}

#[test]
fn input_and_output_boundaries_across_windows() {
    let routes = routes();
    for (kind, config, limit) in [
        (API, json!({}), 1024),
        (DOWNLOAD, json!({}), 16),
        (API, json!({"operation":"getPatches","resource":"patch"}), 1),
        (
            API,
            json!({"operation":"getUpstreamFixes","resource":"fix"}),
            1,
        ),
    ] {
        assert!(Action::new(kind, &config, &routes, limit).is_ok());
        assert!(Action::new(kind, &config, &routes, limit + 1).is_err());
    }
    for (count, bytes) in [(MAX_ROWS / 2, 2), (1, 8 * MIB)] {
        let run =
            |_: &Action<'_>, _: &Source| Ok(vec![format!("\"{}\"", "x".repeat(bytes - 2)); count]);
        for offset in 0..2 {
            let NodeResult::Output(items) = execute(API, window(offset, 1, false), run).unwrap()
            else {
                panic!()
            };
            assert_eq!(items.len(), count);
            assert!(
                matches!(&items[count-1], Outcome::Item(i) if i.origin.as_ref().unwrap().index == offset)
            );
        }
        assert!(
            matches!(execute(API, window(2, 1, true), |_, _| Ok(vec!["{}".into()])),
            Err(NodeError::Execution(e)) if e.contains("split inputs"))
        );
    }
}

#[test]
fn lineage_and_shared_output_budget() {
    let run = |_: &Action<'_>, src: &Source| match src.index {
        0 => Ok(vec![]),
        16 => Err("invalid release".into()),
        _ => Ok(vec!["{}".into(), "{}".into()]),
    };
    let NodeResult::Output(first) = execute(API, window(0, 15, true), run).unwrap() else {
        panic!()
    };
    assert_eq!(first.len(), 28);
    let NodeResult::Output(next) = execute(API, window(15, 2, true), run).unwrap() else {
        panic!()
    };
    assert!(matches!(&next[1],Outcome::Item(row) if row.origin.as_ref().unwrap().index==15));
    assert!(matches!(&next[2],Outcome::Failure(err) if err.origin.index==16));
    assert!(execute(API, window(15, 2, false), run).is_err());
    for exhausted in [(MAX_ROWS, 0), (0, 16 * MIB)] {
        OUTPUT.set(exhausted);
        assert!(execute(API, window(15, 1, true), run).is_err());
    }
}
