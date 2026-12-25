use super::*;
use request::Action;
use serde_json::json;
use wormation_plugin_sdk::{
    forms,
    guest_v3::{BatchWindow, PortItems, host::HttpResponse},
};

const ROOT: &str = "https://mirror.example.org/proxy/api/v1";
fn config(mut c: Value) -> Value {
    c["credential"] = json!({"origin":"https://mirror.example.org","url":format!("{ROOT}/")});
    c
}
fn plan(kind: &str, c: Value) -> Result<request::Plan> {
    let c = config(c);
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
    Action::new(API, &config(c), &routes(), 1)?.items(reply(body))
}

#[test]
fn validate_all_declared_lookups_and_operations() {
    let mut routes = routes();
    for desc in MagentoWatch::descriptors() {
        let schema: Value = serde_json::from_str(&desc.config_schema).unwrap();
        let mut checked = schema.clone();
        let lookups = checked.as_object_mut().unwrap().remove("lookups").unwrap();
        for (field, route) in lookups.as_object().unwrap() {
            checked = forms::with_lookup(checked, field, route.clone()).unwrap();
        }
        assert_eq!(checked, schema);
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
        let c = config(entry["config"].clone());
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
        assert_eq!(p.http.timeout_ms, 30_000);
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
    for base in [
        "",
        "http://mirror.example.org/api",
        "https://mirror.example.org/x/../y",
        "https://mirror.example.org/%2f",
        "https://mirror.example.org/x?k=v",
        "https://mirror.example.org@evil.com/api",
        "https://mirror.example.org/x#f",
    ] {
        let mut c = config(json!({}));
        c["credential"]["url"] = json!(base);
        assert!(Action::new(API, &c, &routes, 1).is_err());
    }
    assert!(Action::new(API, &json!({}), &routes, 1).is_err());
    assert!(Action::new(DOWNLOAD, &config(json!({})), &routes, 17).is_err());
    assert!(
        Action::new(
            API,
            &config(json!({"resource":"patch","operation":"getPatches"})),
            &routes,
            2
        )
        .is_err()
    );
    assert!(Action::new(API, &config(json!({})), &routes, 1025).is_err());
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
fn reverse_lookups_and_safe_files() {
    let mut c = json!({"resource":"patch","operation":"getPatchComposerFile","startWith":"id","knownId":"A","commerceVersion":"2.4.7","commercePackage":"magento/module-tax","distribution":"magento-commerce","version":"stale","patchId":"stale"});
    let p = plan(DOWNLOAD, c.clone()).unwrap();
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
    c["commercePackage"] = json!("a/b/c");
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
        let msg = Action::new(API, &config(c.clone()), &routes(), 1)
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
        config: config(json!({})).to_string(),
        inputs: vec![PortItems {
            port: "main".into(),
            items: json!(vec![json!({}); count]).to_string(),
        }],
        batch: Some(BatchWindow { offset, total: 17 }),
        collect_item_errors: collect,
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
