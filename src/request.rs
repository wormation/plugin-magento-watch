use super::{API, DOWNLOAD, MIB, Result, Route, Shape, Value, host::HttpRequest};
use std::collections::BTreeMap;

const API_ROOT: &str = "https://magento.watch/api/v1";

pub struct Action<'a> {
    pub op: &'a str,
    pub route: &'a Route,
    pub download: bool,
    pub raw: bool,
    cfg: &'a Value,
}

pub struct Plan {
    pub http: HttpRequest,
    pub id: String,
    pub distribution: String,
    pub version: String,
    pub filename: String,
    pub mime: String,
}

fn setting<'a>(cfg: &'a Value, key: &str, default: &'a str) -> Result<&'a str> {
    cfg.get(key)
        .map_or(Some(default), Value::as_str)
        .ok_or_else(|| format!("Choose {key}"))
}

fn flag(cfg: &Value, key: &str, default: bool) -> Result<bool> {
    cfg.get(key)
        .map_or(Some(default), Value::as_bool)
        .ok_or_else(|| format!("{key} must be a boolean"))
}

fn segment(s: &str) -> bool {
    !matches!(s, "" | "." | "..")
        && s.len() <= 255
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

fn encode(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char)
        } else {
            write!(out, "%{b:02X}").unwrap()
        }
    }
    out
}

fn valid_date(s: &str) -> bool {
    if s.len() != 10
        || !s.is_ascii()
        || !s.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
    {
        return false;
    }
    let y = s[..4].parse::<u32>().unwrap();
    let last = match &s[5..7] {
        "02" if y.is_multiple_of(400) || y.is_multiple_of(4) && !y.is_multiple_of(100) => 29,
        "02" => 28,
        "04" | "06" | "09" | "11" => 30,
        "01" | "03" | "05" | "07" | "08" | "10" | "12" => 31,
        _ => return false,
    };
    y != 0 && (1..=last).contains(&s[8..].parse::<u32>().unwrap())
}

impl<'a> Action<'a> {
    pub fn new(
        kind: &str,
        cfg: &'a Value,
        routes: &'a BTreeMap<String, Route>,
        total: u32,
    ) -> Result<Self> {
        let download = kind == DOWNLOAD;
        let op = setting(
            cfg,
            "operation",
            if download {
                "getPatchComposerBundle"
            } else {
                "getLatestVersion"
            },
        )?;
        let resource = setting(cfg, "resource", if download { "patch" } else { "version" })?;
        let route = routes
            .get(op)
            .filter(|r| {
                r.resource == resource
                    && matches!(r.shape, Shape::Zip | Shape::Diff) == download
                    && (download || kind == API)
            })
            .ok_or("Choose a valid operation for this resource")?;
        if download && total > 16 {
            return Err("Split downloads into at most 16 files".into());
        }
        if total > 1024 || route.shape == Shape::Catalog && total > 1 {
            return Err(
                "Use one input for a full catalog, or split other reads into at most 1,024 inputs"
                    .into(),
            );
        }
        Ok(Self {
            op,
            route,
            download,
            raw: !download && flag(cfg, "useRawData", false)?,
            cfg,
        })
    }

    pub fn request(&self, mut render: impl FnMut(&str) -> Result<Value>) -> Result<Plan> {
        let cfg = self.cfg;
        let r = self.route;
        let needs = |key: &str| r.required.iter().any(|k| k == key);
        let mut read = |key: &str| -> Result<String> {
            if cfg.get(key).is_none() {
                return Ok(String::new());
            }
            match render(key)? {
                Value::String(s) if s.len() <= 2048 && !s.chars().any(char::is_control) => {
                    Ok(s.trim().to_owned())
                }
                Value::Number(n) if key == "limit" => Ok(n.to_string()),
                _ => Err(format!("Check {key}: expected a short value")),
            }
        };
        let distribution = if needs("distribution") {
            setting(cfg, "distribution", "magento-community")?
        } else if self.op == "getPatch" {
            setting(cfg, "detailDistribution", "")?
        } else {
            ""
        };
        if !(matches!(distribution, "magento-community" | "magento-commerce")
            || distribution == "mage-os" && !self.download && self.op != "getPatch"
            || distribution.is_empty() && !needs("distribution"))
        {
            return Err("Choose a supported distribution".into());
        }
        let patch = r.resource == "patch";
        let version = if needs("version") {
            read("version")?
        } else if self.op == "getPatch" {
            read("detailVersion")?
        } else {
            String::new()
        };
        if !version.is_empty() && distribution.is_empty() {
            return Err("Choose a distribution for this version".into());
        }
        if (needs("version") || !version.is_empty())
            && (!segment(&version) || matches!(version.as_str(), "supported" | "latest" | "secure"))
        {
            return Err("Enter an exact release including any patch suffix".into());
        }
        let id = if needs("id") {
            let key = if patch {
                "patchId"
            } else if r.resource == "fix" {
                "fixId"
            } else {
                "bulletinId"
            };
            let id = read(key)?;
            if !segment(&id) || id == "search" {
                return Err(format!("Enter a valid {key}"));
            }
            id
        } else {
            String::new()
        };
        let mut path = r
            .path
            .replace("{distribution}", distribution)
            .replace("{version}", &version)
            .replace("{id}", &id);
        let mut filename = String::new();
        if r.shape == Shape::Diff {
            let (vendor, file) = match setting(cfg, "fileMode", "package")? {
                "file" => (read("vendor")?, read("file")?),
                "package" => {
                    let name = if patch { "patchPackage" } else { "fixPackage" };
                    let package = read(name)?;
                    let (vendor, component) = package
                        .split_once('/')
                        .ok_or("Choose a Composer package such as magento/module-catalog")?;
                    if !segment(component) {
                        return Err("Invalid Composer package".into());
                    }
                    (vendor.to_owned(), format!("{component}.patch"))
                }
                _ => return Err("Choose a package or a filename".into()),
            };
            if !segment(&vendor) || !segment(&file) || file.starts_with('.') {
                return Err("Enter vendor and filename without paths".into());
            }
            path = path.replace("{vendor}", &vendor).replace("{file}", &file);
            filename = file;
        } else if r.shape == Shape::Zip {
            if id.starts_with('.') || id.len() > 242 {
                return Err("Invalid download ID".into());
            }
            filename = format!("{id}-composer.zip");
        }
        let mut params = Vec::new();
        for key in &r.query {
            let val = match key.as_str() {
                "distribution" => distribution.to_owned(),
                "version" => version.clone(),
                "tests" => if flag(cfg, key, true)? {
                    "with"
                } else {
                    "without"
                }
                .into(),
                "includeUnmatched" | "includeExcluded" | "includeInapplicable" => {
                    flag(cfg, key, false)?.to_string()
                }
                "severity" => setting(cfg, key, "")?.into(),
                _ => read(key)?,
            };
            if val.is_empty() {
                continue;
            }
            match key.as_str() {
                "severity" if !matches!(val.as_str(), "critical" | "important" | "moderate") => {
                    return Err("Choose a bulletin severity".into());
                }
                "since" if !valid_date(&val) => {
                    return Err("Enter a real date in YYYY-MM-DD format".into());
                }
                "ref" if val.len() != 12 || !val.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    return Err("Enter a 12-character hexadecimal commit prefix".into());
                }
                "limit" if !val.parse::<u8>().is_ok_and(|n| (1..=50).contains(&n)) => {
                    return Err("Ranked result limit must be an integer from 1 to 50".into());
                }
                "modules" | "categories" => params.extend(
                    val.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| format!("{key}={}", encode(s))),
                ),
                _ => params.push(format!("{key}={}", encode(&val))),
            }
        }
        if !params.is_empty() {
            path.push('?');
            path.push_str(&params.join("&"))
        }
        let size = match r.shape {
            Shape::Zip | Shape::Diff => 64,
            Shape::Catalog => 10,
            _ => 2,
        };
        let http = HttpRequest {
            method: "GET".into(),
            url: format!("{API_ROOT}{path}"),
            headers: vec![("Accept".into(), r.mime.clone())],
            body: None,
            max_response_bytes: (size * MIB) as u32,
            // Leave time to report a request error before the 30s guest deadline.
            timeout_ms: 25_000,
        };
        Ok(Plan {
            http,
            id,
            version,
            distribution: distribution.into(),
            filename,
            mime: r.mime.clone(),
        })
    }
}
