//! Public Magento Watch API. The host owns expressions and binary storage.
use serde::Deserialize;
use serde_json::Value;
use std::{cell::Cell, collections::BTreeMap};
use wormation_plugin_sdk::guest_v3::{
    self, Capability, Context, Descriptor, ItemError, NodeError, NodeResult, Outcome, OutputItem,
    Source, exports::wormation::node::node::Guest, host,
};

mod request;
mod response;
#[cfg(test)]
mod tests;

const API: &str = "magentowatch.api";
const DOWNLOAD: &str = "magentowatch.download";
const API_FORM: &str = include_str!(concat!(env!("OUT_DIR"), "/api.json"));
const DOWNLOAD_FORM: &str = include_str!(concat!(env!("OUT_DIR"), "/download.json"));
const ROUTES: &str = include_str!(concat!(env!("OUT_DIR"), "/routes.json"));
const MIB: usize = 1024 * 1024;
const MAX_ROWS: usize = 100_000;
type Result<T> = std::result::Result<T, String>;

#[derive(Deserialize, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Shape {
    Health,
    Versions,
    Version,
    Security,
    Records,
    Record,
    Catalog,
    Hits,
    Zip,
    Diff,
}

#[derive(Deserialize, Debug)]
struct Route {
    resource: String,
    path: String,
    query: Vec<String>,
    required: Vec<String>,
    mime: String,
    shape: Shape,
}

fn routes() -> BTreeMap<String, Route> {
    serde_json::from_str(ROUTES).expect("compiled Magento Watch routes")
}

struct MagentoWatch;

impl Guest for MagentoWatch {
    fn descriptors() -> Vec<Descriptor> {
        use Capability::*;
        [
            (
                API,
                "Magento Watch",
                "Check release support, requirements and bulletins. Find quality patches and upstream fixes.",
                API_FORM,
                vec![Http, Expressions, Batch],
            ),
            (
                DOWNLOAD,
                "Magento Watch Download",
                "Save a Composer ZIP or a single package diff for review.",
                DOWNLOAD_FORM,
                vec![Expressions, BinaryDownload],
            ),
        ]
        .into_iter()
        .map(|(kind, name, description, schema, requires)| Descriptor {
            kind: kind.into(),
            display_name: name.into(),
            description: description.into(),
            category: "Integrations".into(),
            icon: "plugin:watch".into(),
            inputs: vec!["main".into()],
            outputs: vec!["main".into()],
            dynamic_outputs: false,
            automatic_retry: false,
            config_schema: schema.into(),
            requires,
        })
        .collect()
    }

    fn output_ports(_: String, _: String) -> Vec<String> {
        vec!["main".into()]
    }

    fn execute(kind: String, ctx: Context) -> std::result::Result<NodeResult, NodeError> {
        execute(&kind, ctx, |action, source| {
            let plan = action.request(|name| {
                let raw = host::render(name, source)
                    .map_err(|_| format!("Check the expression for {name}"))?;
                serde_json::from_str(&raw).map_err(|_| format!("Invalid value for {name}"))
            })?;
            if action.download {
                let reply = host::download(&plan.http).map_err(|err| {
                    if let Some(code) = err
                        .strip_prefix("file download failed with status ")
                        .and_then(|s| s.split_whitespace().next()?.parse().ok())
                    {
                        return response::status_error(code);
                    }
                    "Download failed. Check grants, destination, timeout and 64 MiB total limit."
                        .into()
                })?;
                plan.download(&reply)
            } else {
                let reply = host::http_fetch(&plan.http).map_err(|_| {
                    "Request failed. Check magento.watch host approval, timeout and size limit. Try searching by release."
                })?;
                action.items(reply)
            }
        })
    }
}

// A host instance lives for one execution, including all its batch windows.
thread_local! { static OUTPUT: Cell<(usize,usize)> = const { Cell::new((0,0)) }; }

fn execute(
    kind: &str,
    ctx: Context,
    mut run: impl FnMut(&request::Action<'_>, &Source) -> Result<Vec<String>>,
) -> std::result::Result<NodeResult, NodeError> {
    let config: Value = serde_json::from_str(&ctx.config)
        .map_err(|_| NodeError::Config("Invalid Magento Watch configuration".into()))?;
    let inputs = ctx
        .inputs
        .iter()
        .find(|p| p.port == "main")
        .map_or("[]", |p| &p.items);
    let count = serde_json::from_str::<Vec<serde::de::IgnoredAny>>(inputs)
        .map_err(|_| NodeError::Execution("Expected main input items".into()))?
        .len() as u32;
    let (offset, total) = ctx
        .batch
        .as_ref()
        .map_or((0, count), |b| (b.offset, b.total));
    if offset == 0 {
        OUTPUT.set((0, 0));
    }
    let routes = routes();
    let action = request::Action::new(kind, &config, &routes, total).map_err(NodeError::Config)?;
    let mut outcomes = Vec::new();
    for index in offset..offset + count {
        let origin = Source {
            port: "main".into(),
            index,
        };
        let result = run(&action, &origin)
            .map_err(|e| format!("Magento Watch {} (input {}): {e}", action.op, index + 1));
        let (rows, bytes) = OUTPUT.get();
        let (added, size) = match &result {
            Ok(items) => (items.len(), items.iter().map(String::len).sum()),
            Err(message) => (1, message.len()),
        };
        if rows + added > MAX_ROWS || bytes + size > 16 * MIB {
            return Err(NodeError::Execution("Magento Watch output exceeds 100,000 items or 16 MiB. Search by release or split inputs.".into()));
        }
        OUTPUT.set((rows + added, bytes + size));
        match result {
            Ok(items) => outcomes.extend(items.into_iter().map(|item| {
                Outcome::Item(OutputItem {
                    port: "main".into(),
                    item,
                    origin: Some(origin.clone()),
                })
            })),
            Err(message) if ctx.collect_item_errors => {
                outcomes.push(Outcome::Failure(ItemError { origin, message }))
            }
            Err(message) => return Err(NodeError::Execution(message)),
        }
    }
    Ok(NodeResult::Output(outcomes))
}

guest_v3::export_v3!(MagentoWatch with_types_in guest_v3);
