use std::fs;

use goodfetch_protocol::foxhound::frontier::MatchedLink;
use goodfetch_protocol::page::read::PageRead;
use goodfetch_step_format::{StepListCaps, StepListProduct};
use goodfetch_step_runner::{
    CompiledStepList, FORBIDDEN_V1_METHODS, MockProtocolTransport, RunnerVerdict,
    STEP_RUNNER_VERSION, StepRunInput, StepRunner,
};
use serde_json::json;
use std::collections::BTreeMap;
use tempfile::tempdir;

/// Counted-work benchmark for the `Step-list execution` shared path.
///
/// Runs 5 multi-action / multi-field units (`>= 3` units) inside 1 single Foxhound Run through an
/// instrumented `MockProtocolTransport` and proves:
/// - `0` schema/regex compiles per action and per row (compiled ONCE at startup)
/// - `0` manifest/config reads per action and per row (read ONCE at startup)
/// - `0` gateway/DB calls per action and per row
/// - `<= 1` `page.read` call per extraction step
/// - `0` forbidden page JS injection calls (`page.evaluate`, `locator.evaluate_all`, `page.add_init_script`)
#[tokio::test]
async fn step_list_execution_counted_work_benchmark() {
    let pkg_dir = tempdir().expect("temp package dir");

    let manifest_toml = r#"
name = "step-list-benchmark"
entry = "steps.json"
format = "1"
product = "foxhound"
primary_dataset = "listings"

[access]
sites = ["bench.example.com"]

[[datasets]]
name = "listings"
key = ["page_url"]

[datasets.schema]
"$schema" = "https://json-schema.org/draft/2020-12/schema"
type = "object"
required = ["title", "sku", "price", "listed_on", "page_url"]

[datasets.schema.properties.title]
type = "string"

[datasets.schema.properties.sku]
type = "string"

[datasets.schema.properties.price]
type = "number"

[datasets.schema.properties.listed_on]
type = "string"

[datasets.schema.properties.page_url]
type = "string"

[[field_rules]]
dataset = "listings"
field = "title"
rule = "required"

[[field_rules]]
dataset = "listings"
field = "price"
rule = "range"
min = 1
max = 10000

[[field_rules]]
dataset = "listings"
field = "listed_on"
rule = "format"
format = "date"

[[field_rules]]
dataset = "listings"
rule = "row_count"
min = 5
max = 5
"#;

    let units: Vec<String> = (1..=5)
        .map(|i| format!("https://bench.example.com/item/{i}"))
        .collect();

    let steps_json = json!({
        "format": "1",
        "for_each": {
            "input": {
                "name": "item_urls",
                "type": "list",
                "label": "Item URLs",
                "domains": ["bench.example.com"],
                "default": units
            }
        },
        "steps": [
            {
                "id": "st_extract_item",
                "name": "extract_item",
                "only_if": {
                    "is": "url matches",
                    "matches": "https://bench.example.com/item/*"
                },
                "do": [
                    {
                        "id": "ac_expand",
                        "kind": "click",
                        "target": {
                            "target_id": "tg_expand",
                            "frames": [],
                            "ladder": [{ "kind": "css", "value": "button.expand-details" }]
                        }
                    },
                    {
                        "id": "ac_wait",
                        "kind": "wait for element",
                        "target": {
                            "target_id": "tg_panel",
                            "frames": [],
                            "ladder": [{ "kind": "css", "value": ".details-panel" }]
                        },
                        "state": "visible"
                    },
                    {
                        "id": "ac_focus",
                        "kind": "press",
                        "key": "Escape",
                        "target": null
                    }
                ],
                "extract": [
                    {
                        "dataset": "listings",
                        "fields": {
                            "title": {
                                "id": "fd_title",
                                "target_id": "tg_title",
                                "frames": [],
                                "ladder": [{ "kind": "css", "value": "h1.title" }],
                                "read": { "kind": "text" },
                                "type": "text",
                                "required": true,
                                "clean": [{ "kind": "trim" }, { "kind": "collapse spaces" }],
                                "identifies": false
                            },
                            "sku": {
                                "id": "fd_sku",
                                "target_id": "tg_sku",
                                "frames": [],
                                "ladder": [{ "kind": "css", "value": ".sku" }],
                                "read": { "kind": "text" },
                                "type": "text",
                                "required": true,
                                "clean": [{ "kind": "keep match", "pattern": "SKU-([0-9]+)" }],
                                "identifies": false
                            },
                            "price": {
                                "id": "fd_price",
                                "target_id": "tg_price",
                                "frames": [],
                                "ladder": [{ "kind": "css", "value": ".price" }],
                                "read": { "kind": "text" },
                                "type": "number",
                                "required": true,
                                "clean": [{ "kind": "number", "decimal": "." }],
                                "identifies": false
                            },
                            "listed_on": {
                                "id": "fd_listed",
                                "target_id": "tg_listed",
                                "frames": [],
                                "ladder": [{ "kind": "css", "value": ".listed-on" }],
                                "read": { "kind": "text" },
                                "type": "date",
                                "required": true,
                                "clean": [{ "kind": "date", "order": "year first" }],
                                "identifies": false
                            },
                            "page_url": {
                                "id": "fd_url",
                                "context": "url",
                                "type": "url",
                                "required": true,
                                "clean": [],
                                "identifies": true
                            }
                        }
                    }
                ],
                "follow": [
                    {
                        "links": "a.related",
                        "label": "extract_item",
                        "include": ["^https://bench\\.example\\.com/related/[0-9]+$"],
                        "exclude": ["/draft"]
                    }
                ]
            }
        ]
    })
    .to_string();

    fs::write(pkg_dir.path().join("goodfetch-cloud.toml"), manifest_toml).expect("write manifest");
    fs::write(pkg_dir.path().join("steps.json"), steps_json).expect("write steps.json");

    // Compile ONCE before execution starts.
    let compiled =
        CompiledStepList::load_package_readonly(pkg_dir.path(), &StepListCaps::default())
            .expect("compile package once");
    assert_eq!(compiled.product, StepListProduct::Foxhound);
    assert_eq!(
        compiled.compile_metrics.manifest_reads, 1,
        "manifest read exactly once at startup"
    );
    assert_eq!(
        compiled.compile_metrics.schema_compiles, 1,
        "dataset JSON Schema compiled exactly once at startup"
    );
    assert_eq!(
        compiled.compile_metrics.regex_compiles, 4,
        "1 clean RE2 + 1 url-matches glob + 2 follow include/exclude regexes compiled ONCE at startup"
    );

    // Drop the package directory before execution to prove physically that 0 manifest/config reads
    // happen during execution!
    drop(pkg_dir);

    let transport = MockProtocolTransport::new();
    for i in 1..=5 {
        let url = format!("https://bench.example.com/item/{i}");
        transport.set_links_for_url(
            &url,
            vec![MatchedLink {
                href: Some("/related/draft".to_owned()),
                url: Some("https://bench.example.com/related/draft".to_owned()),
                text: "Draft".to_owned(),
                attributes: BTreeMap::new(),
            }],
        );
        transport.push_page_read_for_url(
            &url,
            PageRead {
                values: serde_json::from_value(json!({
                    "title": format!("  Widget   #{i}  "),
                    "sku": format!("Code: SKU-{i:04}"),
                    "price": format!("$ {}.50", i * 10),
                    "listed_on": format!("2026-12-0{i}")
                }))
                .expect("map"),
                unread: Vec::new(),
            },
        );
    }

    let report = StepRunner::execute(&compiled, StepRunInput::default(), &transport)
        .await
        .expect("benchmark execution succeeds");

    // Verify all 5 multi-action / multi-field units executed inside 1 single Run.
    assert_eq!(report.step_runner_version, STEP_RUNNER_VERSION);
    assert_eq!(transport.call_count("crawl.start"), 1);
    assert_eq!(report.items_processed, 5);
    assert_eq!(report.rows_emitted, 5);
    assert_eq!(report.counters.actions_executed, 15); // 5 units * 3 actions
    assert_eq!(report.counters.rows_observed, 5);
    assert_eq!(report.counters.extraction_steps_executed, 5);
    assert_eq!(report.quality.verdict, RunnerVerdict::Verified);

    // Strict counted-work contracts:
    // 1. 0 schema/regex compiles per action and per row.
    assert_eq!(report.counters.schema_compiles_during_run, 0);
    assert_eq!(report.counters.regex_compiles_during_run, 0);

    // 2. 0 manifest/config reads per action and per row.
    assert_eq!(report.counters.manifest_reads_during_run, 0);

    // 3. 0 gateway/DB calls per action and per row.
    assert_eq!(report.counters.gateway_or_db_calls_during_run, 0);
    let counts = transport.method_counts();
    for method in counts.keys() {
        assert!(
            !method.starts_with("gateway.") && !method.starts_with("db."),
            "unexpected gateway/DB call `{method}` during step-list execution"
        );
    }

    // 4. <= 1 `page.read` call per extraction step (4 element fields batched into 1 `page.read`).
    assert_eq!(transport.call_count("page.read"), 5);
    assert_eq!(report.counters.page_reads, 5);
    assert!(
        report.counters.max_page_reads_per_extraction_step <= 1,
        "expected <= 1 page.read per extraction step, observed {}",
        report.counters.max_page_reads_per_extraction_step
    );

    // 5. 0 page JS injection calls.
    for forbidden in FORBIDDEN_V1_METHODS {
        assert_eq!(transport.call_count(forbidden), 0);
    }
    assert_eq!(transport.forbidden_attempts(), 0);

    // Verify cleaned output values across units.
    assert_eq!(report.emitted_rows[0]["sku"], json!("0001"));
    assert_eq!(report.emitted_rows[4]["price"], json!(50.5));
    assert_eq!(report.emitted_rows[4]["_item_index"], json!(4));
}
