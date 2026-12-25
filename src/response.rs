use crate::{
    MAX_ROWS, MIB, Result, Shape,
    request::{Action, Plan},
};
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};
use serde_json::{Value, json, value::RawValue};
use wormation_plugin_sdk::guest_v3::host::HttpResponse;

pub fn status_error(status: u16) -> String {
    let hint = match status {
        300..=399 => "Magento Watch redirected the request. Redirects are disabled.",
        400 => "Check the distribution, exact version and filters.",
        401 | 403 => "Check worker access to magento.watch.",
        404 => "Check the ID, release and package compatibility.",
        429 => "Wait before running again.",
        502 => "The upstream patch is unavailable. Try again later.",
        _ => "Check service health.",
    };
    format!("HTTP {status}. {hint}")
}

fn media_type(s: &str) -> &str {
    s.split(';').next().unwrap_or("").trim()
}

impl Plan {
    pub fn download(&self, envelope: &str) -> Result<Vec<String>> {
        let reply: Value =
            serde_json::from_str(envelope).map_err(|_| "Invalid download metadata")?;
        let file = &reply["binary"];
        let mime = media_type(reply["headers"]["content-type"].as_str().unwrap_or(""));
        if reply["status"] != 200
            || !mime.eq_ignore_ascii_case(&self.mime)
            || file["id"].as_str().is_none_or(str::is_empty)
            || !file["size"]
                .as_u64()
                .is_some_and(|s| s > 0 && s <= 64 * MIB as u64)
        {
            return Err(
                "Expected a complete Composer ZIP or package diff. Check the ID and version."
                    .into(),
            );
        }
        let item = json!({
            "id": self.id,
            "distribution": self.distribution,
            "version": self.version,
            "filename": self.filename,
            "contentType": self.mime,
            "binary": {"id": file["id"], "size": file["size"]},
        });
        Ok(vec![item.to_string()])
    }
}

// Visit keyed collections in wire order. Retain the original object bytes so
// a 5 MiB catalog never needs a second, fully expanded JSON tree in WASM.
#[derive(Deserialize)]
struct Collection<'a> {
    #[serde(borrow, deserialize_with = "records")]
    data: Vec<&'a RawValue>,
}

fn records<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<&'de RawValue>, D::Error> {
    struct Records;
    impl<'de> Visitor<'de> for Records {
        type Value = Vec<&'de RawValue>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a keyed object")
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut rows = Vec::new();
            while let Some((_, row)) = map.next_entry::<serde::de::IgnoredAny, &RawValue>()? {
                if rows.len() == MAX_ROWS || !row.get().starts_with('{') {
                    return Err(serde::de::Error::custom("invalid or excessive records"));
                }
                rows.push(row);
            }
            Ok(rows)
        }
    }
    d.deserialize_map(Records)
}

const BAD: &str = "Unexpected Magento Watch response. Check service health and the API version.";

impl Action<'_> {
    pub fn items(&self, reply: HttpResponse) -> Result<Vec<String>> {
        if reply.status != 200 {
            return Err(status_error(reply.status));
        }
        let mut headers = json!({});
        for (k, v) in reply.headers {
            let key = k.to_ascii_lowercase();
            if matches!(
                key.as_str(),
                "content-type"
                    | "etag"
                    | "cache-control"
                    | "date"
                    | "last-modified"
                    | "content-length"
            ) {
                headers[key] = Value::String(v);
            }
        }
        if !media_type(headers["content-type"].as_str().unwrap_or(""))
            .eq_ignore_ascii_case("application/json")
        {
            return Err(BAD.into());
        }
        let body = std::str::from_utf8(&reply.body).map_err(|_| BAD)?;
        if self.raw {
            let obj: &RawValue = serde_json::from_str(body).map_err(|_| BAD)?;
            if !obj.get().starts_with('{') {
                return Err(BAD.into());
            }
            return Ok(vec![format!(
                r#"{{"status":200,"headers":{headers},"body":{}}}"#,
                obj.get()
            )]);
        }
        if matches!(
            self.route.shape,
            Shape::Versions | Shape::Records | Shape::Catalog
        ) {
            let rows: Collection = serde_json::from_str(body).map_err(|_| BAD)?;
            if self.op == "getLatestVersion" && rows.data.len() != 1 {
                return Err(BAD.into());
            }
            return Ok(rows.data.into_iter().map(|r| r.get().to_owned()).collect());
        }
        let mut root: Value = serde_json::from_str(body).map_err(|_| BAD)?;
        if self.route.shape == Shape::Health {
            if !root["status"].is_string() || !root["distributions"].is_array() {
                return Err(BAD.into());
            }
            return Ok(vec![root.to_string()]);
        }
        let data = root.get_mut("data").ok_or(BAD)?.take();
        match self.route.shape {
            Shape::Version if data["version"].is_string() => Ok(vec![data.to_string()]),
            Shape::Security if data["version"].is_string() && data["status"].is_string() => {
                Ok(vec![data.to_string()])
            }
            Shape::Record if data["id"].is_string() => Ok(vec![data.to_string()]),
            Shape::Hits => hits(data),
            _ => Err(BAD.into()),
        }
    }
}

fn hits(mut data: Value) -> Result<Vec<String>> {
    let hits = data
        .as_object_mut()
        .and_then(|d| d.remove("hits"))
        .ok_or(BAD)?;
    let Value::Array(hits) = hits else {
        return Err(BAD.into());
    };
    if !data["distribution"].is_string()
        || !data["version"].is_string()
        || !data["mode"].is_string()
        || !data["coverage"].is_object()
    {
        return Err(BAD.into());
    }
    match data["status"].as_str() {
        Some("unknown" | "unknown-version") if hits.is_empty() => {
            data.as_object_mut().unwrap().remove("id");
            data["statusOnly"] = json!(true);
            return Ok(vec![data.to_string()]);
        }
        Some("ok") => {}
        _ => return Err(BAD.into()),
    }
    let mut budget = 16 * MIB;
    let mut rows = Vec::new();
    for mut hit in hits {
        if !hit["id"].is_string() {
            return Err(BAD.into());
        }
        for key in ["distribution", "version", "mode", "status", "coverage"] {
            hit[key] = data[key].clone();
        }
        let row = hit.to_string();
        budget = budget
            .checked_sub(row.len())
            .ok_or("Search output exceeds 16 MiB. Narrow the query.")?;
        if rows.len() == MAX_ROWS {
            return Err("Too many results. Narrow the query.".into());
        }
        rows.push(row);
    }
    Ok(rows)
}
